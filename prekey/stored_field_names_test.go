// SPDX-License-Identifier: Apache-2.0

package prekey

import (
	"context"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"edo.dev/ake"
)

// fieldRole is what a field of a stored or restore form holds, in the terms
// the package documentation names them by.
type fieldRole int

const (
	ownID         fieldRole = iota // the value's own identifier
	otherID                        // the identifier of another value
	expectedValue                  // what a restore checks the value against
	privateX25519                  // a private X25519 scalar
	publicX25519                   // the public half of the value's own X25519 key
	mlkemSeed                      // the private half of an ML-KEM key, as its seed
	mlkemPublic                    // the public half of the value's own ML-KEM key
	otherKey                       // a public key that is no half of the value's own key
	signature                      // a signature
	signParams                     // the signed context, party and timestamp
	signed                         // the context, the party or the time itself
	contents                       // a value the form holds
)

// storedFieldRoles gives the role of every exported field of every stored
// form, of the ake.Bundle, ake.OneTimePreKey and ake.SignParams inside them,
// and of both restore values.
var storedFieldRoles = map[reflect.Type]map[string]fieldRole{
	reflect.TypeFor[PrivateEpoch](): {
		"ID": ownID, "SignParams": signParams, "SignedPreKeyPublic": publicX25519,
		"SignedPreKeyPrivate": privateX25519, "SignedPreKeySignature": signature, "OneTimePreKeys": contents,
	},
	reflect.TypeFor[PublicEpoch]():          {"ID": ownID, "Bundle": contents, "OneTimePreKeys": contents},
	reflect.TypeFor[PrivateOneTimePreKey](): {"Record": contents, "X25519Private": privateX25519, "MLKEMSeed": mlkemSeed},
	reflect.TypeFor[PrivateReplenishment](): {"EpochID": otherID, "BatchID": contents, "OneTimePreKeys": contents},
	reflect.TypeFor[ake.Bundle](): {
		"PartyID": signed, "IdentityKey": otherKey, "SignedPreKey": otherKey, "Signature": signature, "Timestamp": signed,
	},
	reflect.TypeFor[ake.OneTimePreKey](): {
		"ID": ownID, "X25519": publicX25519, "MLKEM": mlkemPublic, "Signature": signature, "SignedPreKeyID": otherID,
	},
	reflect.TypeFor[ake.SignParams](): {"Context": signed, "PartyID": signed, "Timestamp": signed},
	reflect.TypeFor[ake.SignedPreKeyRestoreParams](): {
		"SignParams": signParams, "ExpectedX25519Public": expectedValue, "X25519Private": privateX25519,
		"Signature": signature, "ExpectedID": expectedValue,
	},
	reflect.TypeFor[ake.OneTimePreKeyRestoreParams](): {
		"SignParams": signParams, "SignedPreKeyPublic": otherKey, "ID": ownID, "ExpectedX25519Public": expectedValue,
		"ExpectedMLKEMPublic": expectedValue, "X25519Private": privateX25519, "MLKEMSeed": mlkemSeed, "Signature": signature,
	},
}

// The stored forms and the restore values name their fields as the package
// documentation says: the test walks every exported field of each, which a
// field added to one of them fails until it has a role here, and holds each
// rule of the paragraph against the field's name and type. Every field name
// is in the paragraph, and the lists it gives by name are exactly the fields
// of that role. The sentences on ID, the private scalars, the ML-KEM seed,
// the signatures and SignParams name the fields of their role exactly and
// the types that have them, and the fields of ake.SignParams and the party
// and the time of ake.Bundle in their order.
func TestStoredFormFieldsAreNamedAsTheDocumentationSays(t *testing.T) {
	restoreValues := []reflect.Type{reflect.TypeFor[ake.SignedPreKeyRestoreParams](), reflect.TypeFor[ake.OneTimePreKeyRestoreParams]()}
	byRole := map[fieldRole][]string{}
	for typ, roles := range storedFieldRoles {
		fields := map[string]reflect.StructField{}
		for i := range typ.NumField() {
			if field := typ.Field(i); field.IsExported() {
				fields[field.Name] = field
			}
		}
		for name := range fields {
			if _, found := roles[name]; !found {
				t.Errorf("%s.%s has no role in this test", typ, name)
			}
		}
		for name, role := range roles {
			field, found := fields[name]
			if !found {
				t.Errorf("%s has no exported field %s", typ, name)
				continue
			}
			byRole[role] = append(byRole[role], name)
			where := typ.String() + "." + name
			switch ft := field.Type; {
			case (name == "ID") != (role == ownID):
				t.Errorf("%s: ID is the value's own identifier and nothing else", where)
			case role == ownID || role == otherID:
				if ft != reflect.TypeFor[ake.SignedPreKeyID]() && ft != reflect.TypeFor[ake.OneTimePreKeyID]() {
					t.Errorf("%s is an identifier of type %s", where, ft)
				}
			case strings.HasPrefix(name, "Expected") != (role == expectedValue):
				t.Errorf("%s: a name begins with the word expected exactly where the field holds what a restore checks", where)
			case role == expectedValue && !slices.Contains(restoreValues, typ):
				t.Errorf("%s: an expected value outside the restore values", where)
			case (ft == reflect.TypeFor[ake.X25519PrivateKey]()) != (role == privateX25519):
				t.Errorf("%s: an X25519PrivateKey field is exactly a private scalar", where)
			case role == privateX25519:
				public := strings.TrimSuffix(name, "Private") + "Public"
				if !strings.HasSuffix(name, "Private") || (!hasField(fields, public, publicX25519, roles) && !hasField(fields, "ExpectedX25519Public", expectedValue, roles) && !hasRecord(fields)) {
					t.Errorf("%s: a private scalar is named with the word Private, beside its public half", where)
				}
			case (ft == reflect.TypeFor[ake.MLKEMSeed]()) != (role == mlkemSeed):
				t.Errorf("%s: an MLKEMSeed field is exactly the private half of an ML-KEM key", where)
			case role == mlkemSeed:
				if name != "MLKEMSeed" || (!hasField(fields, "ExpectedMLKEMPublic", expectedValue, roles) && !hasRecord(fields)) {
					t.Errorf("%s: an ML-KEM seed is named MLKEMSeed, beside the public half", where)
				}
			case role == publicX25519 || role == otherKey:
				if ft != reflect.TypeFor[ake.X25519PublicKey]() && ft != reflect.TypeFor[ake.PublicIdentity]() {
					t.Errorf("%s holds a public key of type %s", where, ft)
				}
			case role == mlkemPublic && ft != reflect.TypeFor[ake.MLKEMEncapsulationKey]():
				t.Errorf("%s holds an ML-KEM public key of type %s", where, ft)
			case (ft == reflect.TypeFor[[]byte]()) != (role == signature):
				t.Errorf("%s: a []byte field is exactly a signature", where)
			case role == signature && name != "Signature" && !(name == "SignedPreKeySignature" && typ == reflect.TypeFor[PrivateEpoch]()):
				t.Errorf("%s: a signature is SignedPreKeySignature in PrivateEpoch and Signature everywhere else", where)
			case (ft == reflect.TypeFor[ake.SignParams]()) != (role == signParams) || (role == signParams && name != "SignParams"):
				t.Errorf("%s: the signed params are named SignParams", where)
			case role == signed && ft != reflect.TypeFor[string]() && ft != reflect.TypeFor[time.Time]():
				t.Errorf("%s holds a signed value of type %s", where, ft)
			}
		}
	}

	text := foldedComments(t, "doc.go")
	start := strings.Index(text, "The stored forms, the ake.Bundle, ake.OneTimePreKey and ake.SignParams inside them")
	end := strings.Index(text, "PrivateEpoch.RestoreParams and PrivateOneTimePreKey.RestoreParams build the restore values")
	if start < 0 || end < start {
		t.Fatal("doc.go has no paragraph that names the fields of the stored forms")
	}
	paragraph := text[start:end]
	words := regexp.MustCompile(`[A-Za-z0-9]+`).FindAllString(paragraph, -1)
	for _, names := range byRole {
		for _, name := range names {
			if !slices.Contains(words, name) {
				t.Errorf("the paragraph on field names does not name %s", name)
			}
		}
	}
	listed := func(pattern string) []string {
		t.Helper()
		found := regexp.MustCompile(pattern).FindStringSubmatch(paragraph)
		if found == nil {
			t.Fatalf("the paragraph on field names has no sentence of the form %s", pattern)
		}
		return regexp.MustCompile(`[A-Z]\w+`).FindAllString(strings.Join(found[1:], " "), -1)
	}
	same := func(what string, documented, fields []string) {
		t.Helper()
		documented, fields = slices.Compact(slices.Sorted(slices.Values(documented))), slices.Compact(slices.Sorted(slices.Values(fields)))
		if !slices.Equal(documented, fields) {
			t.Errorf("the paragraph names %v as %s, and the fields of that role are %v", documented, what, fields)
		}
	}
	same("the fields whose names begin with the word expected",
		listed(`The fields whose names begin with the word "expected" are (\w+), (\w+) and (\w+), in the restore values only`), byRole[expectedValue])
	same("identifiers of another value",
		listed(`An identifier of another value is named for that value: (\w+) is the epoch a PrivateReplenishment appends to, and (\w+) the epoch`), byRole[otherID])
	same("public keys other than a half of the value's own key",
		listed(`The fields that hold a public key other than a half of the value's own key are (\w+) in ake\.Bundle and (\w+) in ake\.OneTimePreKeyRestoreParams, both the public key of the epoch's signed prekey, and (\w+) in ake\.Bundle`), byRole[otherKey])
	same("the other fields", listed(`The other fields hold what they name: (\w+), (\w+), (\w+) and (\w+)\.`), byRole[contents])

	// The sentences that give a role by the names of its fields name them
	// exactly, and the types they name them in are the types that have them.
	sentence := func(pattern string) []string {
		t.Helper()
		found := regexp.MustCompile(pattern).FindStringSubmatch(paragraph)
		if found == nil {
			t.Fatalf("the paragraph on field names has no sentence of the form %s", pattern)
		}
		return found[1:]
	}
	typeName := func(typ reflect.Type) string { return strings.TrimPrefix(typ.String(), "prekey.") }
	typesWith := func(name string) []string {
		var types []string
		for typ, roles := range storedFieldRoles {
			if _, found := roles[name]; found {
				types = append(types, typeName(typ))
			}
		}
		return types
	}
	roleIn := func(typ, name string) (fieldRole, bool) {
		for candidate, roles := range storedFieldRoles {
			if typeName(candidate) == typ {
				role, found := roles[name]
				return role, found
			}
		}
		return 0, false
	}
	// expectedOf reports whether typ has a field name that is what a restore
	// checks a public key of type key against.
	expectedOf := func(typ, name string, key reflect.Type) bool {
		for candidate, roles := range storedFieldRoles {
			if typeName(candidate) == typ {
				field, found := candidate.FieldByName(name)
				return found && roles[name] == expectedValue && field.Type == key
			}
		}
		return false
	}
	restoreNames := []string{typeName(restoreValues[0]), typeName(restoreValues[1])}
	// sameTypes compares the types the paragraph names a field in with the
	// types that have it.
	sameTypes := func(field string, documented []string) {
		t.Helper()
		types := typesWith(field)
		documented, types = slices.Compact(slices.Sorted(slices.Values(documented))), slices.Compact(slices.Sorted(slices.Values(types)))
		if !slices.Equal(documented, types) {
			t.Errorf("the paragraph names %v as the types that have %s, and the types that have it are %v", documented, field, types)
		}
	}

	id := sentence(`ID is the value's own identifier and nothing else: the epoch's in (\w+) and (\w+), the one-time prekey's in (ake\.\w+) and (ake\.\w+)\.`)
	sameTypes("ID", id)

	private := sentence(`A private X25519 scalar is named with the word Private: (\w+), beside its public half (\w+) in (\w+), and (\w+), ` +
		`whose public half is the X25519 of the Record in a (\w+) and (\w+) in a restore value\.`)
	same("the private X25519 scalars", []string{private[0], private[3]}, byRole[privateX25519])
	sameTypes(private[0], private[2:3])
	switch role, found := roleIn(private[2], private[1]); {
	case !found:
		t.Errorf("the paragraph names %s the public half of %s in %s, and %s has no such field", private[1], private[0], private[2], private[2])
	case role != publicX25519:
		t.Errorf("the paragraph names %s the public half of %s in %s, and %s.%s is not the public half of the value's own X25519 key", private[1], private[0], private[2], private[2], private[1])
	}
	for _, typ := range typesWith(private[3]) {
		_, record := roleIn(typ, "Record")
		if !(typ == private[4] && record) && !(slices.Contains(restoreNames, typ) && expectedOf(typ, private[5], reflect.TypeFor[ake.X25519PublicKey]())) {
			t.Errorf("%s.%s has its public half neither in the Record of a %s nor in %s of a restore value", typ, private[3], private[4], private[5])
		}
	}

	seed := sentence(`The private half of an ML-KEM key is kept as the seed it is derived from, (\w+), beside the MLKEM of the Record or (\w+)\.`)
	same("the ML-KEM seeds", seed[:1], byRole[mlkemSeed])
	for _, typ := range typesWith(seed[0]) {
		if _, record := roleIn(typ, "Record"); !record && !expectedOf(typ, seed[1], reflect.TypeFor[ake.MLKEMEncapsulationKey]()) {
			t.Errorf("%s.%s has its public half neither in a Record nor in %s", typ, seed[0], seed[1])
		}
	}

	signatures := sentence(`A signature is (\w+) in (\w+) and (\w+) everywhere else\.`)
	same("the signatures", []string{signatures[0], signatures[2]}, byRole[signature])
	sameTypes(signatures[0], signatures[1:2])
	for typ, roles := range storedFieldRoles {
		for name, role := range roles {
			want := signatures[2]
			if typeName(typ) == signatures[1] {
				want = signatures[0]
			}
			if role == signature && name != want {
				t.Errorf("the paragraph names the signature of %s %s, and its signature is %s", typeName(typ), want, name)
			}
		}
	}

	params := sentence(`(\w+), in (\w+) and both restore values, is the (\w+), (\w+) and (\w+) that were signed, ` +
		`and ake\.Bundle carries the party and the time as (\w+) and (\w+) too\.`)
	same("the signed params", params[:1], byRole[signParams])
	sameTypes(params[0], append([]string{params[1]}, restoreNames...))
	// The fields of ake.SignParams are named in the order they are declared,
	// and the party and the time of ake.Bundle in the order the sentence
	// names them: the party a string, the time a time.Time.
	var signParamsFields, bundleSigned []string
	for i := range reflect.TypeFor[ake.SignParams]().NumField() {
		if field := reflect.TypeFor[ake.SignParams]().Field(i); field.IsExported() {
			signParamsFields = append(signParamsFields, field.Name)
		}
	}
	for name, role := range storedFieldRoles[reflect.TypeFor[ake.Bundle]()] {
		if role == signed {
			bundleSigned = append(bundleSigned, name)
		}
	}
	if !slices.Equal(params[2:5], signParamsFields) {
		t.Errorf("the paragraph names %v, in this order, as the fields of ake.SignParams, and they are %v", params[2:5], signParamsFields)
	}
	same("the signed values of ake.Bundle", params[5:7], bundleSigned)
	for i, want := range []reflect.Type{reflect.TypeFor[string](), reflect.TypeFor[time.Time]()} {
		what := [...]string{"party", "time"}[i]
		if field, found := reflect.TypeFor[ake.Bundle]().FieldByName(params[5+i]); !found || field.Type != want {
			t.Errorf("the paragraph names %s the %s of ake.Bundle, and that is not a field of type %s", params[5+i], what, want)
		}
	}
}

// The sentences of the paragraph on field names that say what a field
// holds hold for the values a Manager hands its backend: an identifier of
// another value names the epoch a PrivateReplenishment appends to and the
// epoch an ake.OneTimePreKey record is signed under; the public keys other
// than a half of the value's own key are the epoch's signed prekey and the
// identity's key; a restore checks the value against each field whose name
// begins with the word expected, and refuses it when one of them is
// changed; and the RestoreParams of the stored epoch and of a stored
// one-time prekey build restore values that restore them.
func TestStoredFormFieldsHoldWhatTheDocumentationSays(t *testing.T) {
	text := foldedComments(t, "doc.go")
	sentence := func(pattern string) []string {
		t.Helper()
		found := regexp.MustCompile(pattern).FindStringSubmatch(text)
		if found == nil {
			t.Fatalf("the paragraph on field names has no sentence of the form %s", pattern)
		}
		return found[1:]
	}
	other := sentence(`(\w+) is the epoch a PrivateReplenishment appends to, and (\w+) the epoch under whose signed prekey an ake\.OneTimePreKey record is signed\.`)
	keys := sentence(`The fields that hold a public key other than a half of the value's own key are (\w+) in ake\.Bundle and (\w+) in ake\.OneTimePreKeyRestoreParams, ` +
		`both the public key of the epoch's signed prekey, and (\w+) in ake\.Bundle, the identity's\.`)
	sentence(`The fields whose names begin with the word "expected" are \w+, \w+ and \w+, in the restore values only: what a restore checks the value against\.`)
	builds := sentence(`(\w+)\.RestoreParams and (\w+)\.RestoreParams build the restore values from a (\w+) epoch and a (\w+) one-time prekey\.`)
	if epoch := map[string]string{"stored": "PrivateEpoch", "published": "PublicEpoch"}[builds[2]]; epoch != builds[0] {
		t.Errorf("the paragraph says %s.RestoreParams builds from a %s epoch, which is a %s", builds[0], builds[2], epoch)
	}
	if key := map[string]string{"stored": "PrivateOneTimePreKey", "published": "ake.OneTimePreKey"}[builds[3]]; key != builds[1] {
		t.Errorf("the paragraph says %s.RestoreParams builds from a %s one-time prekey, which is a %s", builds[1], builds[3], key)
	}

	identity, backend, m := newTestManager(t)
	r, err := m.PrepareRotation(testParams(0), 1)
	if err != nil {
		t.Fatal(err)
	}
	epochID := r.Public().ID
	if err := r.Stage(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := r.Publish(context.Background()); err != nil {
		t.Fatal(err)
	}
	replenishment, err := m.PrepareReplenishment(1)
	if err != nil {
		t.Fatal(err)
	}
	if err := replenishment.Commit(context.Background()); err != nil {
		t.Fatal(err)
	}
	backend.mu.Lock()
	stored, bundle, replenished := clonePrivate(backend.staged[epochID]), backend.published.Bundle, clonePrivateReplenishment(*backend.seenReplenishment)
	backend.mu.Unlock()
	defer stored.clear()
	defer replenished.clear()
	field := func(value any, name string) any {
		t.Helper()
		f := reflect.ValueOf(value).FieldByName(name)
		if !f.IsValid() {
			t.Fatalf("%T has no field %s", value, name)
		}
		return f.Interface()
	}

	if got := field(replenished, other[0]); got != epochID {
		t.Errorf("%s of a PrivateReplenishment is %v, and the epoch it appends to is %v", other[0], got, epochID)
	}
	for _, key := range stored.OneTimePreKeys {
		if got := field(key.Record, other[1]); got != epochID {
			t.Errorf("%s of an ake.OneTimePreKey record is %v, and the epoch it is signed under is %v", other[1], got, epochID)
		}
	}
	otk := &stored.OneTimePreKeys[0]
	restore := otk.RestoreParams(stored.SignParams, stored.SignedPreKeyPublic)
	defer clear(restore.X25519Private[:])
	defer clear(restore.MLKEMSeed)
	if got := field(bundle, keys[0]); got != stored.SignedPreKeyPublic {
		t.Errorf("%s of the ake.Bundle is not the public key of the epoch's signed prekey", keys[0])
	}
	if got := field(restore, keys[1]); got != stored.SignedPreKeyPublic {
		t.Errorf("%s of ake.OneTimePreKeyRestoreParams is not the public key of the epoch's signed prekey", keys[1])
	}
	if got := field(bundle, keys[2]); got != identity.Public() {
		t.Errorf("%s of the ake.Bundle is not the identity's key", keys[2])
	}

	spk, err := identity.SignedPreKeyFromPrivate(stored.RestoreParams())
	if err != nil {
		t.Fatalf("the restore values PrivateEpoch.RestoreParams builds from the stored epoch: %v", err)
	}
	if spk.ID() != epochID {
		t.Errorf("the stored epoch restores as %v, want %v", spk.ID(), epochID)
	}
	spk.Zero()
	pair, err := identity.OneTimePreKeyFromPrivate(restore)
	if err != nil {
		t.Fatalf("the restore values PrivateOneTimePreKey.RestoreParams builds from a stored one-time prekey: %v", err)
	}
	if pair.Public().ID != otk.Record.ID {
		t.Errorf("the stored one-time prekey restores as %v, want %v", pair.Public().ID, otk.Record.ID)
	}
	pair.Zero()

	anotherID, err := ake.ParseSignedPreKeyID("0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	// changed returns restore with its field name changed: one byte of a key
	// flipped, or another identifier.
	changed := func(restore any, name string) any {
		v := reflect.New(reflect.TypeOf(restore)).Elem()
		v.Set(reflect.ValueOf(restore))
		f := v.FieldByName(name)
		switch {
		case f.Kind() == reflect.Array:
			f.Index(0).SetUint(f.Index(0).Uint() ^ 1)
		case f.Type() == reflect.TypeFor[ake.SignedPreKeyID]():
			f.Set(reflect.ValueOf(anotherID))
		default:
			t.Fatalf("%s.%s is of type %s, which this test cannot change", v.Type(), name, f.Type())
		}
		return v.Interface()
	}
	restores := map[reflect.Type]func(name string) error{
		reflect.TypeFor[ake.SignedPreKeyRestoreParams](): func(name string) error {
			spk, err := identity.SignedPreKeyFromPrivate(changed(stored.RestoreParams(), name).(ake.SignedPreKeyRestoreParams))
			if err == nil {
				spk.Zero()
			}
			return err
		},
		reflect.TypeFor[ake.OneTimePreKeyRestoreParams](): func(name string) error {
			restore := changed(otk.RestoreParams(stored.SignParams, stored.SignedPreKeyPublic), name).(ake.OneTimePreKeyRestoreParams)
			defer clear(restore.MLKEMSeed)
			pair, err := identity.OneTimePreKeyFromPrivate(restore)
			if err == nil {
				pair.Zero()
			}
			return err
		},
	}
	for typ, restoreWith := range restores {
		checked := 0
		for i := range typ.NumField() {
			if name := typ.Field(i).Name; strings.HasPrefix(name, "Expected") {
				checked++
				if err := restoreWith(name); err == nil {
					t.Errorf("a restore from %s with %s changed succeeds; the paragraph says a restore checks the value against it", typ, name)
				}
			}
		}
		if checked == 0 {
			t.Errorf("%s has no field whose name begins with the word expected", typ)
		}
	}
}

// hasField reports whether fields holds name with the given role.
func hasField(fields map[string]reflect.StructField, name string, role fieldRole, roles map[string]fieldRole) bool {
	_, found := fields[name]
	return found && roles[name] == role
}

// hasRecord reports whether fields holds the published record of a one-time
// prekey, which holds the public halves.
func hasRecord(fields map[string]reflect.StructField) bool {
	record, found := fields["Record"]
	return found && record.Type == reflect.TypeFor[ake.OneTimePreKey]()
}
