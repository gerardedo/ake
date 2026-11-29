// SPDX-License-Identifier: Apache-2.0

package prekey

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"
	"time"

	"edo.dev/ake"
)

// The files testdata/stored-*.json and testdata/stored-*.gob are the values
// a Backend is handed to keep, as a backend stores them with encoding/json
// and encoding/gob. Both encodings write the exported field names, so the
// files are what a backend already holds on disk: a value read from them
// must stay the value that was written.
//
// A golden file that a tagged release holds is never rewritten and never
// removed. When a field is added to a stored type, the value the test builds
// changes with it, and the flag -update-stored writes its form to a new pair
// of files beside the earlier ones: <name>.2.json and <name>.2.gob after
// <name>.json and <name>.gob, then .3, and so on. The flag writes a file
// only where none exists; it overwrites nothing, and it writes nothing
// while the newest JSON file is the value's encoding. The newest pair holds
// the current value. Original Ed25519-only fixtures remain as rejection
// cases. Their .2 siblings hold the earlier hybrid suite and their .3 siblings
// hold the current suite.
var updateStored = flag.Bool("update-stored", false, "write the stored-form files under prekey/testdata that do not exist")

// storedFormCase is one value and the name of its files under testdata.
type storedFormCase struct {
	file                 string
	value                any
	incompatibleVersions int
}

// checkStoredForm holds the stored form of every case in both encodings.
// For encoding/json the value's encoding is the file, byte for byte. A gob
// stream numbers its types by the order in which the process first met
// them, so its bytes differ between runs that agree on every value; there
// the file is read, and a newly written stream is read, and both must give
// the value. In both encodings the newest file decodes to a value equal to
// the one the test built.
//
// Every pair present is read. Compatible prior forms retain all their fields
// and agree between JSON and gob. The original Ed25519-only forms are checked
// for rejection at decoding, verification or restoration. An unclaimed
// stored-* file fails the test.
func checkStoredForm(t *testing.T, dir string, update bool, cases []storedFormCase) {
	t.Helper()
	known := map[string]bool{}
	for _, c := range cases {
		encoded := map[string][]byte{}
		for _, e := range storageEncodings {
			data, err := e.encode(c.value)
			if err != nil {
				t.Fatalf("%s: encoding %T: %v", e.name, c.value, err)
			}
			encoded[e.name] = data
		}
		if update {
			writeStoredForm(t, dir, c.file, encoded)
		}
		var current any
		if err := json.Unmarshal(encoded["json"], &current); err != nil {
			t.Fatalf("%T: its JSON encoding does not parse: %v", c.value, err)
		}
		// What each earlier JSON file decodes to, for the gob file beside it.
		var earlier []any
		for _, name := range []string{"json", "gob"} {
			e := storageEncodingNamed(t, name)
			files := storedFormFiles(dir, c.file, e.name)
			if len(files) == 0 {
				t.Errorf("%s has no %s file under %s; -update-stored writes it", c.file, e.name, dir)
				continue
			}
			for i, path := range files {
				known[path] = true
				golden, err := os.ReadFile(path)
				if err != nil {
					t.Fatalf("read %s: %v", path, err)
				}
				got := reflect.New(reflect.TypeOf(c.value))
				if err := e.decode(golden, got.Interface()); err != nil {
					if i < c.incompatibleVersions && i < len(files)-1 {
						if e.name == "json" {
							earlier = append(earlier, nil)
						}
						continue
					}
					t.Errorf("%s does not decode as %T: %v", path, c.value, err)
					continue
				}
				switch newest := i == len(files)-1; {
				case newest:
					if e.name == "json" && !bytes.Equal(encoded["json"], golden) {
						t.Errorf("%T encodes with encoding/json as\n%s\nand %s holds\n%s", c.value, encoded["json"], path, golden)
					}
					if !reflect.DeepEqual(got.Elem().Interface(), c.value) {
						t.Errorf("%s decodes as\n%+v\nwant\n%+v", path, got.Elem().Interface(), c.value)
					}
				case e.name == "json":
					var held any
					if err := json.Unmarshal(golden, &held); err != nil {
						t.Fatalf("%s does not parse: %v", path, err)
					}
					if i >= c.incompatibleVersions && !jsonHolds(current, held) {
						t.Errorf("%s holds\n%s\nwhich is not all in %T as it encodes\n%s", path, golden, c.value, encoded["json"])
					}
					earlier = append(earlier, got.Elem().Interface())
				case i >= len(earlier):
					t.Errorf("%s has no JSON file of the same form beside it", path)
				case !reflect.DeepEqual(got.Elem().Interface(), earlier[i]):
					t.Errorf("%s decodes as\n%+v\nand the JSON file beside it as\n%+v", path, got.Elem().Interface(), earlier[i])
				}
			}
			got := reflect.New(reflect.TypeOf(c.value))
			if err := e.decode(encoded[e.name], got.Interface()); err != nil {
				t.Errorf("a newly written %s stream does not decode as %T: %v", e.name, c.value, err)
			} else if !reflect.DeepEqual(got.Elem().Interface(), c.value) {
				t.Errorf("a newly written %s stream decodes as\n%+v\nwant\n%+v", e.name, got.Elem().Interface(), c.value)
			}
		}
		if inJSON, inGob := len(storedFormFiles(dir, c.file, "json")), len(storedFormFiles(dir, c.file, "gob")); inJSON != inGob {
			t.Errorf("%s has %d JSON files and %d gob files; every form has one of each", c.file, inJSON, inGob)
		}
	}
	present, err := filepath.Glob(filepath.Join(dir, "stored-*"))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range present {
		if !known[path] {
			t.Errorf("%s is a stored-form file that no case reads: its name is not <name>.json, <name>.gob or one of those with the next number, for a value this test builds", path)
		}
	}
}

// storageEncodingNamed returns the storage encoding of that name.
func storageEncodingNamed(t *testing.T, name string) storageEncoding {
	t.Helper()
	for _, e := range storageEncodings {
		if e.name == name {
			return e
		}
	}
	t.Fatalf("no storage encoding is named %q", name)
	return storageEncoding{}
}

// storedFormFiles returns the files of one value in one encoding, oldest
// first: name.ext, then name.2.ext, name.3.ext and so on, up to the first
// number that has no file.
func storedFormFiles(dir, name, ext string) []string {
	var files []string
	for n := 1; ; n++ {
		path := filepath.Join(dir, name+"."+ext)
		if n > 1 {
			path = filepath.Join(dir, name+"."+strconv.Itoa(n)+"."+ext)
		}
		if _, err := os.Stat(path); err != nil {
			return files
		}
		files = append(files, path)
	}
}

// writeStoredForm writes the value's two encodings as its next pair of
// files, unless its newest JSON file is the JSON encoding already. It
// creates files and refuses to write over one.
func writeStoredForm(t *testing.T, dir, name string, encoded map[string][]byte) {
	t.Helper()
	have := storedFormFiles(dir, name, "json")
	if len(have) > 0 {
		newest, err := os.ReadFile(have[len(have)-1])
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(newest, encoded["json"]) {
			return
		}
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for ext, data := range encoded {
		path := filepath.Join(dir, name+"."+ext)
		if len(have) > 0 {
			path = filepath.Join(dir, name+"."+strconv.Itoa(len(have)+1)+"."+ext)
		}
		file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			t.Fatalf("a stored-form file is never written over: %v", err)
		}
		if _, err := file.Write(data); err != nil {
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// jsonHolds reports whether whole holds everything part holds: every member
// of an object of part is a member of the object at the same place in
// whole, with a value that holds it in turn; arrays have the same length
// and hold each other element by element; anything else is equal.
func jsonHolds(whole, part any) bool {
	switch part := part.(type) {
	case map[string]any:
		object, ok := whole.(map[string]any)
		if !ok {
			return false
		}
		for name, value := range part {
			if in, found := object[name]; !found || !jsonHolds(in, value) {
				return false
			}
		}
		return true
	case []any:
		array, ok := whole.([]any)
		if !ok || len(array) != len(part) {
			return false
		}
		for i := range part {
			if !jsonHolds(array[i], part[i]) {
				return false
			}
		}
		return true
	default:
		return reflect.DeepEqual(whole, part)
	}
}

func readStoredFormVersion(t *testing.T, dir, file string, version int, e storageEncoding, out any) {
	t.Helper()
	name := file
	if version > 1 {
		name += "." + strconv.Itoa(version)
	}
	path := filepath.Join(dir, name+"."+e.name)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if err := e.decode(data, out); err != nil {
		t.Fatalf("%s does not decode as %T: %v", path, out, err)
	}
}

// storedFormKeys are the fixed keys of the first known-answer case of the
// ake package, which the stored-form files are built from: its
// testdata/kat.json for the keys and signatures and its
// testdata/kat-kem-bridge.json for the ML-KEM seed.
type storedFormKeys struct {
	identityPrivate ake.IdentityPrivateKey
	identityPublic  ake.PublicIdentity
	params          ake.SignParams
	spkID           ake.SignedPreKeyID
	spkPublic       [32]byte
	spkPrivate      [32]byte
	spkSig          []byte
	otkID           ake.OneTimePreKeyID
	otkPublic       [32]byte
	otkPrivate      [32]byte
	mlkemPublic     [ake.MLKEMEncapsulationKeySize]byte
	mlkemSeed       []byte
	otkSig          []byte
}

func loadStoredFormKeys(t *testing.T) storedFormKeys {
	t.Helper()
	readJSON := func(name string, v any) {
		t.Helper()
		path := filepath.Join("..", "testdata", name)
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		if err := json.Unmarshal(raw, v); err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
	}
	unhex := func(name, s string, size int) []byte {
		t.Helper()
		b, err := hex.DecodeString(s)
		if err != nil || len(b) != size {
			t.Fatalf("%s: %d bytes, %v; want %d bytes", name, len(b), err, size)
		}
		return b
	}
	var kat struct {
		Cases []struct {
			ReceiverSeed      string `json:"receiver_seed"`
			ResponderIdentity string `json:"responder_identity"`
			SPKPriv           string `json:"spk_priv"`
			OTKPriv           string `json:"otk_priv"`
			Context           string `json:"context"`
			ResponderID       string `json:"responder_id"`
			Timestamp         int64  `json:"timestamp"`
			OTKID             string `json:"otk_id"`
			SPKPublic         string `json:"spk_public"`
			SPKSignature      string `json:"spk_signature"`
			SPKID             string `json:"spk_id"`
			OTKPublic         string `json:"otk_public"`
			OTKSignature      string `json:"otk_signature"`
		} `json:"cases"`
	}
	readJSON("kat.json", &kat)
	if len(kat.Cases) == 0 {
		t.Fatal("the ake package's kat.json holds no case")
	}
	c := kat.Cases[0]
	var bridge struct {
		D  string `json:"d"`
		Z  string `json:"z"`
		Ek string `json:"ek"`
	}
	readJSON("kat-kem-bridge.json", &bridge)

	rootSeed := unhex("receiver_seed", c.ReceiverSeed, 32)
	mlSeed := sha256.Sum256(append([]byte("ake-test-mldsa-v1"), rootSeed...))
	edSeed := sha256.Sum256(append([]byte("ake-test-ed25519-v1"), rootSeed...))
	xSeed := sha256.Sum256(append([]byte("ake-test-x25519-v1"), rootSeed...))
	xSeed[0] &= 248
	xSeed[31] &= 127
	xSeed[31] |= 64
	private := append(append(append(ake.IdentityPrivateKey{}, mlSeed[:]...), edSeed[:]...), xSeed[:]...)
	var public ake.PublicIdentity
	copy(public[:], unhex("responder_identity", c.ResponderIdentity, len(public)))
	k := storedFormKeys{
		identityPrivate: private,
		identityPublic:  public,
		params:          ake.SignParams{Context: c.Context, PartyID: c.ResponderID, Timestamp: time.Unix(c.Timestamp, 0).UTC()},
		spkPublic:       [32]byte(unhex("spk_public", c.SPKPublic, 32)),
		spkPrivate:      [32]byte(unhex("spk_priv", c.SPKPriv, 32)),
		spkSig:          unhex("spk_signature", c.SPKSignature, ake.SignatureSize),
		otkPublic:       [32]byte(unhex("otk_public", c.OTKPublic, 32)),
		otkPrivate:      [32]byte(unhex("otk_priv", c.OTKPriv, 32)),
		mlkemPublic:     [ake.MLKEMEncapsulationKeySize]byte(unhex("ek", bridge.Ek, ake.MLKEMEncapsulationKeySize)),
		mlkemSeed:       append(unhex("d", bridge.D, 32), unhex("z", bridge.Z, 32)...),
		otkSig:          unhex("otk_signature", c.OTKSignature, ake.SignatureSize),
	}
	var err error
	if k.spkID, err = ake.ParseSignedPreKeyID(c.SPKID); err != nil {
		t.Fatal(err)
	}
	if k.otkID, err = ake.ParseOneTimePreKeyID(c.OTKID); err != nil {
		t.Fatal(err)
	}
	return k
}

func (k storedFormKeys) record() ake.OneTimePreKey {
	return ake.OneTimePreKey{ID: k.otkID, X25519: k.otkPublic, MLKEM: k.mlkemPublic, Signature: bytes.Clone(k.otkSig), SignedPreKeyID: k.spkID}
}

func (k storedFormKeys) privateOneTimePreKey() PrivateOneTimePreKey {
	return PrivateOneTimePreKey{Record: k.record(), X25519Private: k.otkPrivate, MLKEMSeed: bytes.Clone(k.mlkemSeed)}
}

func (k storedFormKeys) privateEpoch() PrivateEpoch {
	return PrivateEpoch{
		ID:                    k.spkID,
		SignParams:            k.params,
		SignedPreKeyPublic:    k.spkPublic,
		SignedPreKeyPrivate:   k.spkPrivate,
		SignedPreKeySignature: bytes.Clone(k.spkSig),
		OneTimePreKeys:        []PrivateOneTimePreKey{k.privateOneTimePreKey()},
	}
}

func (k storedFormKeys) publicEpoch() PublicEpoch {
	return PublicEpoch{
		ID: k.spkID,
		Bundle: ake.Bundle{
			PartyID:      k.params.PartyID,
			IdentityKey:  k.identityPublic,
			SignedPreKey: k.spkPublic,
			Signature:    bytes.Clone(k.spkSig),
			Timestamp:    k.params.Timestamp,
		},
		OneTimePreKeys: []ake.OneTimePreKey{k.record()},
	}
}

// privateReplenishment is the batch of the one stored one-time prekey, with
// the BatchID that the Manager gives that batch.
func (k storedFormKeys) privateReplenishment() PrivateReplenishment {
	batchID := replenishmentBatchID(k.spkID, []ake.OneTimePreKey{k.record()})
	return PrivateReplenishment{EpochID: k.spkID, BatchID: batchID, OneTimePreKeys: []PrivateOneTimePreKey{k.privateOneTimePreKey()}}
}

// The values a Backend is handed to keep hold their stored form: the
// exported field names of PrivateEpoch, PublicEpoch, PrivateReplenishment
// and PrivateOneTimePreKey, and of the ake.SignParams, ake.Bundle and
// ake.OneTimePreKey inside them.
func TestStoredFormOfBackendValues(t *testing.T) {
	k := loadStoredFormKeys(t)
	defer k.identityPrivate.Zero()
	dir := "testdata"
	checkStoredForm(t, dir, *updateStored, []storedFormCase{
		{file: "stored-private-epoch", value: k.privateEpoch(), incompatibleVersions: 2},
		{file: "stored-public-epoch", value: k.publicEpoch(), incompatibleVersions: 2},
		{file: "stored-private-replenishment", value: k.privateReplenishment(), incompatibleVersions: 2},
		{file: "stored-private-one-time-prekey", value: k.privateOneTimePreKey(), incompatibleVersions: 2},
	})

	// What the files hold is usable: the public epoch verifies, the signed
	// prekey restores from the private epoch, the stored replenishment's
	// BatchID is the one the Manager gives its epoch and records, and every
	// stored one-time prekey restores under the signed prekey and is the
	// record the public epoch lists.
	identity, err := ake.IdentityFromPrivate(k.identityPrivate, k.identityPublic)
	if err != nil {
		t.Fatal(err)
	}
	defer identity.Zero()
	for _, e := range storageEncodings {
		var public PublicEpoch
		readStoredFormVersion(t, dir, "stored-public-epoch", 3, e, &public)
		for _, suffix := range []string{"", ".2"} {
			decodePrior := func(name string, out any) error {
				t.Helper()
				raw, err := os.ReadFile(filepath.Join(dir, name+suffix+"."+e.name))
				if err != nil {
					t.Fatal(err)
				}
				return e.decode(raw, out)
			}
			var oldPublic PublicEpoch
			if err := decodePrior("stored-public-epoch", &oldPublic); err == nil {
				t.Fatalf("%s: decoded an earlier suite's public epoch", e.name)
			}
			var oldEpoch PrivateEpoch
			if err := decodePrior("stored-private-epoch", &oldEpoch); err == nil {
				if got, err := identity.SignedPreKeyFromPrivate(oldEpoch.RestoreParams()); got != nil || err == nil {
					t.Fatalf("%s: restored an earlier suite's signed prekey", e.name)
				}
			}
			var oldSingle PrivateOneTimePreKey
			rejectKey := func(key *PrivateOneTimePreKey) {
				t.Helper()
				if got, err := identity.OneTimePreKeyFromPrivate(key.RestoreParams(k.params, k.spkPublic)); got != nil || err == nil {
					t.Fatalf("%s: restored an earlier suite's one-time prekey", e.name)
				}
			}
			if err := decodePrior("stored-private-one-time-prekey", &oldSingle); err == nil {
				rejectKey(&oldSingle)
			}
			for i := range oldEpoch.OneTimePreKeys {
				rejectKey(&oldEpoch.OneTimePreKeys[i])
			}
			var oldBatch PrivateReplenishment
			if err := decodePrior("stored-private-replenishment", &oldBatch); err == nil {
				for i := range oldBatch.OneTimePreKeys {
					rejectKey(&oldBatch.OneTimePreKeys[i])
				}
			}
		}
		var epoch PrivateEpoch
		readStoredFormVersion(t, dir, "stored-private-epoch", 3, e, &epoch)
		var batch PrivateReplenishment
		readStoredFormVersion(t, dir, "stored-private-replenishment", 3, e, &batch)
		var single PrivateOneTimePreKey
		readStoredFormVersion(t, dir, "stored-private-one-time-prekey", 3, e, &single)

		peer, err := public.Bundle.Verify(ake.VerifyOptions{
			Context: epoch.SignParams.Context, ExpectedPartyID: epoch.SignParams.PartyID, ExpectedIdentity: identity.Public(),
			Now: epoch.SignParams.Timestamp.Add(time.Second), MaxAge: time.Hour,
		})
		if err != nil {
			t.Fatalf("%s: the stored public epoch's bundle does not verify: %v", e.name, err)
		}
		if peer.SignedPreKeyID() != public.ID || epoch.ID != public.ID || batch.EpochID != public.ID {
			t.Fatalf("%s: the stored values name epochs %q, %q and %q, and the bundle is of %q", e.name, public.ID, epoch.ID, batch.EpochID, peer.SignedPreKeyID())
		}
		if len(public.OneTimePreKeys) != 1 {
			t.Fatalf("%s: the stored public epoch lists %d one-time prekeys, want 1", e.name, len(public.OneTimePreKeys))
		}
		if _, err := public.OneTimePreKeys[0].Verify(peer); err != nil {
			t.Fatalf("%s: the stored public epoch's one-time prekey does not verify: %v", e.name, err)
		}
		spk, err := identity.SignedPreKeyFromPrivate(epoch.RestoreParams())
		if err != nil {
			t.Fatalf("%s: the stored signed prekey does not restore: %v", e.name, err)
		}
		spk.Zero()
		batchRecords := make([]ake.OneTimePreKey, len(batch.OneTimePreKeys))
		for i := range batch.OneTimePreKeys {
			batchRecords[i] = batch.OneTimePreKeys[i].Record
		}
		if want := BatchID(replenishmentBatchID(batch.EpochID, batchRecords)); batch.BatchID != want {
			t.Fatalf("%s: the stored replenishment's BatchID is %v, and its epoch and records give %v", e.name, batch.BatchID, want)
		}
		keys := append(append([]PrivateOneTimePreKey{single}, epoch.OneTimePreKeys...), batch.OneTimePreKeys...)
		if len(keys) != 3 {
			t.Fatalf("%s: the stored values hold %d one-time prekeys, want 3", e.name, len(keys))
		}
		for i := range keys {
			pair, err := identity.OneTimePreKeyFromPrivate(keys[i].RestoreParams(epoch.SignParams, epoch.SignedPreKeyPublic))
			if err != nil {
				t.Fatalf("%s: stored one-time prekey %d does not restore: %v", e.name, i, err)
			}
			restored := pair.Public()
			if restored.Digest() != public.OneTimePreKeys[0].Digest() {
				t.Fatalf("%s: stored one-time prekey %d is not the record the public epoch lists", e.name, i)
			}
			pair.Zero()
		}
	}
}
