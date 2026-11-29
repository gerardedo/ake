// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"
	"time"
)

// The files testdata/stored-*.json and testdata/stored-*.gob are values of
// this package as a deployment stores them with encoding/json and
// encoding/gob. Both encodings write the exported field names, so the files
// are what a deployment already holds on disk: a value read from them must
// stay the value that was written.
//
// A golden file that a tagged release holds is never rewritten and never
// removed. When a field is added to a stored type, the value the test builds
// changes with it, and the flag -update-stored writes its form to a new pair
// of files beside the earlier ones: <name>.2.json and <name>.2.gob after
// <name>.json and <name>.gob, then .3, and so on. The flag writes a file
// only where none exists; it overwrites nothing, and it writes nothing
// while the newest JSON file is the value's encoding. The newest pair holds
// the current value. The Ed25519-only and first hybrid fixtures remain as rejection cases.
// Their .3 siblings verify and restore under the current suite.
var updateStored = flag.Bool("update-stored", false, "write the stored-form files under testdata that do not exist")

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
// and agree between JSON and gob. The original Ed25519-only and first hybrid forms are checked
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
					if i < c.incompatibleVersions && len(files) > 1 {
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

// readStoredForm decodes one stored-form file into out.
func readStoredForm(t *testing.T, dir, file string, e storageEncoding, out any) {
	readStoredFormVersion(t, dir, file, 1, e, out)
}

// readStoredFormVersion decodes one numbered stored-form file into out.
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

// storedFormKeys are the fixed keys of the first known-answer case, which
// the stored-form files are built from: testdata/kat.json for the keys and
// signatures, testdata/kat-kem-bridge.json for the ML-KEM seed.
type storedFormKeys struct {
	identityPrivate IdentityPrivateKey
	identityPublic  PublicIdentity
	params          SignParams
	spkID           SignedPreKeyID
	spkPublic       [32]byte
	spkPrivate      [32]byte
	spkSig          []byte
	otkID           OneTimePreKeyID
	otkPublic       [32]byte
	otkPrivate      [32]byte
	mlkemPublic     [MLKEMEncapsulationKeySize]byte
	mlkemSeed       []byte
	otkSig          []byte
}

func loadStoredFormKeys(t *testing.T) storedFormKeys {
	t.Helper()
	var file katFile
	loadJSONFixture(t, filepath.Join("testdata", "kat.json"), &file)
	if len(file.Cases) == 0 {
		t.Fatal("testdata/kat.json holds no case")
	}
	c := file.Cases[0]
	seed, mlkemPublic, _, _ := loadKATBridge(t)
	rootSeed := mustHex(t, c.ReceiverSeed)
	mlSeed := sha256.Sum256(append([]byte("ake-test-mldsa-v1"), rootSeed...))
	edSeed := sha256.Sum256(append([]byte("ake-test-ed25519-v1"), rootSeed...))
	xSeed := sha256.Sum256(append([]byte("ake-test-x25519-v1"), rootSeed...))
	xSeed[0] &= 248
	xSeed[31] &= 127
	xSeed[31] |= 64
	private := append(append(append(IdentityPrivateKey{}, mlSeed[:]...), edSeed[:]...), xSeed[:]...)
	var public PublicIdentity
	copy(public[:], mustHex(t, c.ResponderIdentity))
	k := storedFormKeys{
		identityPrivate: private,
		identityPublic:  public,
		params:          SignParams{Context: c.Context, PartyID: c.ResponderID, Timestamp: time.Unix(c.Timestamp, 0).UTC()},
		spkPublic:       [32]byte(mustHex(t, c.SPKPublic)),
		spkPrivate:      [32]byte(mustHex(t, c.SPKPriv)),
		spkSig:          mustHex(t, c.SPKSignature),
		otkPublic:       [32]byte(mustHex(t, c.OTKPublic)),
		otkPrivate:      [32]byte(mustHex(t, c.OTKPriv)),
		mlkemPublic:     mlkemPublic,
		mlkemSeed:       seed,
		otkSig:          mustHex(t, c.OTKSignature),
	}
	var err error
	if k.spkID, err = ParseSignedPreKeyID(c.SPKID); err != nil {
		t.Fatal(err)
	}
	if k.otkID, err = ParseOneTimePreKeyID(c.OTKID); err != nil {
		t.Fatal(err)
	}
	return k
}

func (k storedFormKeys) bundle() Bundle {
	return Bundle{
		PartyID:      k.params.PartyID,
		IdentityKey:  k.identityPublic,
		SignedPreKey: k.spkPublic,
		Signature:    bytes.Clone(k.spkSig),
		Timestamp:    k.params.Timestamp,
	}
}

func (k storedFormKeys) record() OneTimePreKey {
	return OneTimePreKey{ID: k.otkID, X25519: k.otkPublic, MLKEM: k.mlkemPublic, Signature: bytes.Clone(k.otkSig), SignedPreKeyID: k.spkID}
}

func (k storedFormKeys) signedPreKeyRestore() SignedPreKeyRestoreParams {
	return SignedPreKeyRestoreParams{
		SignParams: k.params, ExpectedX25519Public: k.spkPublic, X25519Private: k.spkPrivate,
		Signature: bytes.Clone(k.spkSig), ExpectedID: k.spkID,
	}
}

func (k storedFormKeys) oneTimePreKeyRestore() OneTimePreKeyRestoreParams {
	return OneTimePreKeyRestoreParams{
		SignParams: k.params, SignedPreKeyPublic: k.spkPublic, ID: k.otkID,
		ExpectedX25519Public: k.otkPublic, ExpectedMLKEMPublic: k.mlkemPublic,
		X25519Private: k.otkPrivate, MLKEMSeed: bytes.Clone(k.mlkemSeed), Signature: bytes.Clone(k.otkSig),
	}
}

// The values of this package that a deployment stores keep their stored
// form: the exported field names of SignParams, Bundle, OneTimePreKey and
// the two restore parameter types, and the text form of the two identifier
// types inside them.
func TestStoredFormOfPublicAndRestoreValues(t *testing.T) {
	k := loadStoredFormKeys(t)
	defer k.identityPrivate.Zero()
	dir := "testdata"
	checkStoredForm(t, dir, *updateStored, []storedFormCase{
		{file: "stored-sign-params", value: k.params},
		{file: "stored-bundle", value: k.bundle(), incompatibleVersions: 2},
		{file: "stored-one-time-prekey", value: k.record(), incompatibleVersions: 2},
		{file: "stored-signed-prekey-restore-params", value: k.signedPreKeyRestore(), incompatibleVersions: 2},
		{file: "stored-one-time-prekey-restore-params", value: k.oneTimePreKeyRestore(), incompatibleVersions: 2},
	})

	// What the files hold is usable: the bundle and the record verify, and
	// both key pairs restore under the identity that signed them.
	identity, err := IdentityFromPrivate(k.identityPrivate, k.identityPublic)
	if err != nil {
		t.Fatal(err)
	}
	defer identity.Zero()
	for _, e := range storageEncodings {
		var params SignParams
		readStoredForm(t, dir, "stored-sign-params", e, &params)
		var bundle Bundle
		readStoredFormVersion(t, dir, "stored-bundle", 3, e, &bundle)
		peer, err := bundle.Verify(VerifyOptions{
			Context: params.Context, ExpectedPartyID: params.PartyID, ExpectedIdentity: identity.Public(),
			Now: params.Timestamp.Add(time.Second), MaxAge: time.Hour,
		})
		if err != nil {
			t.Fatalf("%s: the stored bundle does not verify: %v", e.name, err)
		}
		// A previous suite's form can fail at decoding (fixed key sizes), or at
		// verification or restoration (signature size and authenticated suite).
		for _, version := range []string{"", ".2"} {
			decodeOld := func(name string, out any) error {
				data, err := os.ReadFile(filepath.Join(dir, name+version+"."+e.name))
				if err != nil {
					t.Fatal(err)
				}
				return e.decode(data, out)
			}
			if decodeOld("stored-bundle", new(Bundle)) == nil {
				t.Errorf("%s%s: decoded a legacy bundle as the current suite", e.name, version)
			}
			var oldRecord OneTimePreKey
			if decodeOld("stored-one-time-prekey", &oldRecord) == nil {
				if got, err := oldRecord.Verify(peer); got != nil || err == nil {
					t.Errorf("%s%s: accepted a legacy record", e.name, version)
				}
			}
			var oldSPK SignedPreKeyRestoreParams
			if decodeOld("stored-signed-prekey-restore-params", &oldSPK) == nil {
				if got, err := identity.SignedPreKeyFromPrivate(oldSPK); got != nil || !errors.Is(err, ErrInvalidSignature) {
					t.Errorf("%s%s: restoring a legacy signed prekey: %v", e.name, version, err)
				}
			}
			var oldOTK OneTimePreKeyRestoreParams
			if decodeOld("stored-one-time-prekey-restore-params", &oldOTK) == nil {
				if got, err := identity.OneTimePreKeyFromPrivate(oldOTK); got != nil || !errors.Is(err, ErrInvalidSignature) {
					t.Errorf("%s%s: restoring a legacy one-time prekey: %v", e.name, version, err)
				}
			}
		}
		var record OneTimePreKey
		readStoredFormVersion(t, dir, "stored-one-time-prekey", 3, e, &record)
		if _, err := record.Verify(peer); err != nil {
			t.Fatalf("%s: the stored one-time prekey does not verify: %v", e.name, err)
		}
		var spkRestore SignedPreKeyRestoreParams
		readStoredFormVersion(t, dir, "stored-signed-prekey-restore-params", 3, e, &spkRestore)
		spk, err := identity.SignedPreKeyFromPrivate(spkRestore)
		if err != nil {
			t.Fatalf("%s: the stored signed prekey does not restore: %v", e.name, err)
		}
		if spk.ID() != peer.SignedPreKeyID() {
			t.Fatalf("%s: the stored signed prekey restores as %q, and the stored bundle names %q", e.name, spk.ID(), peer.SignedPreKeyID())
		}
		spk.Zero()
		var otkRestore OneTimePreKeyRestoreParams
		readStoredFormVersion(t, dir, "stored-one-time-prekey-restore-params", 3, e, &otkRestore)
		pair, err := identity.OneTimePreKeyFromPrivate(otkRestore)
		if err != nil {
			t.Fatalf("%s: the stored one-time prekey pair does not restore: %v", e.name, err)
		}
		restored := pair.Public()
		if restored.Digest() != record.Digest() {
			t.Fatalf("%s: the stored one-time prekey pair is not the stored record's", e.name)
		}
		pair.Zero()
	}
}
