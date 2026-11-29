// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"
	"time"
)

// slogged returns what each of log/slog's two handlers writes for one
// attribute whose value is v, by the handler's name.
func slogged(v any) map[string]string {
	out := map[string]string{}
	for name, newHandler := range map[string]func(io.Writer) slog.Handler{
		"TextHandler": func(w io.Writer) slog.Handler { return slog.NewTextHandler(w, nil) },
		"JSONHandler": func(w io.Writer) slog.Handler { return slog.NewJSONHandler(w, nil) },
	} {
		var buf bytes.Buffer
		slog.New(newHandler(&buf)).Info("restore", "value", v)
		out[name] = buf.String()
	}
	return out
}

// loggedSecret returns the name of a secret that line shows, in any form
// printedSecret looks for or as base64, and "" when it shows none.
func loggedSecret(line string, secrets map[string][]byte) string {
	if name := printedSecret(line, secrets); name != "" {
		return name
	}
	for name, secret := range secrets {
		if strings.Contains(line, base64.StdEncoding.EncodeToString(secret[:12])) {
			return name
		}
	}
	return ""
}

// log/slog shows no private scalar and no ML-KEM seed through either of its
// handlers: not given one by itself, by pointer or in a group, nor a
// restore form that holds them, by value or by pointer, nor what
// SignedPreKeyPair.Private and OneTimePreKeyPair.Private return. Each of
// those types has a LogValue, which slog takes before MarshalText and before
// encoding/json, and which shows the mask in place of the key.
func TestSlogShowsNoPrivateKeyNorRestoreForm(t *testing.T) {
	k := loadStoredFormKeys(t)
	spk := k.signedPreKeyRestore()
	otk := k.oneTimePreKeyRestore()
	f := newProtocolFixture(t)
	spkPrivate, err := f.spk.Private()
	if err != nil {
		t.Fatal(err)
	}
	otkPrivate, seed, err := f.otk.Private()
	if err != nil {
		t.Fatal(err)
	}
	secrets := map[string][]byte{
		"restored signed prekey scalar":   bytes.Clone(spk.X25519Private[:]),
		"restored one-time prekey scalar": bytes.Clone(otk.X25519Private[:]),
		"restored ML-KEM seed":            bytes.Clone(otk.MLKEMSeed),
		"signed prekey scalar":            bytes.Clone(spkPrivate[:]),
		"one-time prekey scalar":          bytes.Clone(otkPrivate[:]),
		"ML-KEM seed":                     bytes.Clone(seed),
	}
	for name, secret := range secrets {
		if len(secret) < 12 || isAllZero(secret) {
			t.Fatalf("the %s is not live, so the test would show nothing", name)
		}
	}
	for what, v := range map[string]any{
		"an X25519PrivateKey":                spk.X25519Private,
		"a *X25519PrivateKey":                &spk.X25519Private,
		"an MLKEMSeed":                       otk.MLKEMSeed,
		"a *MLKEMSeed":                       &otk.MLKEMSeed,
		"a SignedPreKeyRestoreParams":        spk,
		"a *SignedPreKeyRestoreParams":       &spk,
		"a OneTimePreKeyRestoreParams":       otk,
		"a *OneTimePreKeyRestoreParams":      &otk,
		"a group of a key and a seed":        slog.GroupValue(slog.Any("key", otk.X25519Private), slog.Any("seed", otk.MLKEMSeed)),
		"SignedPreKeyPair.Private's scalar":  spkPrivate,
		"OneTimePreKeyPair.Private's scalar": otkPrivate,
		"OneTimePreKeyPair.Private's seed":   seed,
	} {
		for handler, line := range slogged(v) {
			if name := loggedSecret(line, secrets); name != "" {
				t.Errorf("slog's %s, given %s, shows the %s: %s", handler, what, name, line)
			}
			if !strings.Contains(line, "(…)") {
				t.Errorf("slog's %s, given %s, shows no mask: %s", handler, what, line)
			}
		}
	}

}

// slog masks a private value only when the value of an attribute is one of
// the types with a LogValue, or a pointer to one. Any other shape the
// TextHandler formats with fmt and the JSONHandler with encoding/json, and
// their rules hold: fmt masks the scalar and the seed except in a field
// that is not exported, and encoding/json writes them in full, in a slice,
// a map, an []any and an exported field alike, and leaves out a field that
// is not exported.
func TestSlogFormatsEveryOtherShapeByTheRulesOfFmtOrJSON(t *testing.T) {
	k := loadStoredFormKeys(t)
	spk := k.signedPreKeyRestore()
	secret := map[string][]byte{"scalar": bytes.Clone(spk.X25519Private[:])}
	type exported struct{ Params SignedPreKeyRestoreParams }
	type unexported struct{ params SignedPreKeyRestoreParams }
	for _, c := range []struct {
		what           string
		value          any
		text, jsonForm bool // whether each handler shows the scalar
	}{
		{"a []X25519PrivateKey", []X25519PrivateKey{spk.X25519Private}, false, true},
		{"a map[string]X25519PrivateKey", map[string]X25519PrivateKey{"key": spk.X25519Private}, false, true},
		{"a []SignedPreKeyRestoreParams", []SignedPreKeyRestoreParams{spk}, false, true},
		{"an []any of the parameters", []any{spk}, false, true},
		{"a caller's struct with the parameters in an exported field", exported{spk}, false, true},
		{"a caller's struct with the parameters in a field that is not exported", unexported{spk}, true, false},
	} {
		lines := slogged(c.value)
		for handler, want := range map[string]bool{"TextHandler": c.text, "JSONHandler": c.jsonForm} {
			if shows := loggedSecret(lines[handler], secret) != ""; shows != want {
				t.Errorf("slog's %s, given %s, shows the scalar: %v, want %v: %s", handler, c.what, shows, want, lines[handler])
			}
		}
	}
}

// loggedFields adds to out each attribute of the group value, by its path
// of keys joined with dots, as "SignParams.Timestamp", with its value.
func loggedFields(prefix string, value slog.Value, out map[string]slog.Value) {
	for _, attr := range value.Group() {
		v := attr.Value.Resolve()
		if v.Kind() == slog.KindGroup {
			loggedFields(prefix+attr.Key+".", v, out)
			continue
		}
		out[prefix+attr.Key] = v
	}
}

// fieldsShown adds to out, by the path loggedFields gives, what a group of
// the fields of v shows of each exported field of v, through structs and
// slices, a slice's elements keyed by their index: the private scalar and
// the ML-KEM seed as their masks, a time as itself, a byte slice as
// lower-case hexadecimal, and any other value as its String or its text.
func fieldsShown(t *testing.T, prefix string, v reflect.Value, out map[string]slog.Value) {
	t.Helper()
	for i := range v.NumField() {
		field, value := v.Type().Field(i), v.Field(i)
		if !field.IsExported() {
			continue
		}
		path := prefix + field.Name
		switch {
		case field.Type == reflect.TypeFor[X25519PrivateKey]():
			out[path] = slog.StringValue(privateKeyShown)
		case field.Type == reflect.TypeFor[MLKEMSeed]():
			out[path] = slog.StringValue(mlkemSeedShown)
		case field.Type == reflect.TypeFor[time.Time]():
			out[path] = slog.TimeValue(value.Interface().(time.Time))
		case field.Type == reflect.TypeFor[[]byte]():
			out[path] = slog.StringValue(hex.EncodeToString(value.Bytes()))
		case field.Type.Implements(reflect.TypeFor[fmt.Stringer]()):
			out[path] = slog.StringValue(value.Interface().(fmt.Stringer).String())
		case field.Type.Kind() == reflect.String:
			out[path] = slog.StringValue(value.String())
		case field.Type.Kind() == reflect.Struct:
			fieldsShown(t, path+".", value, out)
		case field.Type.Kind() == reflect.Slice:
			for j := range value.Len() {
				fieldsShown(t, path+"."+strconv.Itoa(j)+".", value.Index(j), out)
			}
		default:
			t.Fatalf("%s is a %s, which this test does not know how a group shows", path, field.Type)
		}
	}
}

// checkLogValueShowsEveryField requires the LogValue slog takes for v, a
// restore or stored form given by value and through a pointer, to be a
// group that holds exactly the fields fieldsShown gives for it, each with
// its value.
func checkLogValueShowsEveryField(t *testing.T, v any) {
	t.Helper()
	want := map[string]slog.Value{}
	fieldsShown(t, "", reflect.ValueOf(v), want)
	pointer := reflect.New(reflect.TypeOf(v))
	pointer.Elem().Set(reflect.ValueOf(v))
	for _, given := range []any{v, pointer.Interface()} {
		value := slog.AnyValue(given).Resolve()
		if value.Kind() != slog.KindGroup {
			t.Fatalf("the LogValue of %T is a %v, want a group", given, value.Kind())
		}
		got := map[string]slog.Value{}
		loggedFields("", value, got)
		for path, w := range want {
			if g, found := got[path]; !found || g.Kind() != w.Kind() || !g.Equal(w) {
				t.Errorf("the LogValue of %T gives %s=%.80v (found %v), want %.80v", given, path, g, found, w)
			}
		}
		for path := range got {
			if _, wanted := want[path]; !wanted {
				t.Errorf("the LogValue of %T gives %s, which is no field of it", given, path)
			}
		}
	}
}

// The LogValue of a restore form is a group of its fields by their names,
// every one of them with its value: the public values as their text forms,
// the signature as lower-case hexadecimal, the context, the party and the
// time of its SignParams as they are, and the masks in place of the
// private scalar and the ML-KEM seed. It leaves the caller's value as it
// was.
func TestRestoreFormLogValueIsAGroupOfItsFields(t *testing.T) {
	k := loadStoredFormKeys(t)
	spk := k.signedPreKeyRestore()
	otk := k.oneTimePreKeyRestore()
	if spk.SignParams.Timestamp.IsZero() || len(spk.Signature) == 0 || len(otk.Signature) == 0 {
		t.Fatal("the stored restore forms hold no timestamp or no signature, so the test would compare nothing there")
	}
	scalar := spk.X25519Private
	checkLogValueShowsEveryField(t, spk)
	checkLogValueShowsEveryField(t, otk)
	if spk.X25519Private != scalar {
		t.Error("SignedPreKeyRestoreParams.LogValue changed the caller's scalar")
	}
}

// heapCopies returns how many times the needles lie, together, in a dump of
// the heap that it writes under dir with the name name.
func heapCopies(t *testing.T, dir, name string, needles ...[]byte) int {
	t.Helper()
	path := filepath.Join(dir, name)
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	debug.WriteHeapDump(file.Fd())
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	return countInFile(t, path, needles)
}

// dumpWindow is the one buffer countInFile reads every dump through. The
// dumps are read with the garbage collector off, so a buffer for each would
// stay on the heap and the next dump would hold it: one buffer of a fixed
// size keeps the heap, and with it each dump, small enough for a 32-bit
// address space, and countInFile clears it, so that the next dump does not
// count its copies again.
var dumpWindow = make([]byte, 1<<20)

// countInFile returns how many times the needles lie, together, in the file
// at path, which it reads as a stream through dumpWindow: the last bytes of
// each read, one fewer than the longest needle, are kept at the start of
// the window for the next, so that a needle across two reads is found once.
func countInFile(t *testing.T, path string, needles [][]byte) int {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	defer clear(dumpWindow)
	keep := 0
	for _, needle := range needles {
		keep = max(keep, len(needle)-1)
	}
	count, carried := 0, 0
	for {
		n, err := file.Read(dumpWindow[carried:])
		window := dumpWindow[:carried+n]
		for _, needle := range needles {
			for from := 0; ; {
				at := bytes.Index(window[from:], needle)
				if at < 0 {
					break
				}
				// A match that ends within the bytes carried over was
				// counted by the read before.
				if from+at+len(needle) > carried {
					count++
				}
				from += at + len(needle)
			}
		}
		if err == io.EOF {
			return count
		}
		if err != nil {
			t.Fatal(err)
		}
		carried = min(keep, len(window))
		copy(dumpWindow, window[len(window)-carried:])
	}
}

// The LogValue of a restore form reads no byte of the private scalar or the
// ML-KEM seed, so a call leaves no copy of either on the heap: a hundred
// calls add fewer than fifty copies of a random scalar and a random seed,
// each as its bytes or as its text in hexadecimal, to a dump of the heap,
// with the garbage collector off so that no copy is collected before the
// dump. A dump of the heap does not show a goroutine's stack, where the
// method's receiver lies: whether the method clears that copy, no dump
// shows.
func TestRestoreFormLogValueLeavesNoCopyOfTheScalar(t *testing.T) {
	skipInShortMode(t, "writes four dumps of the heap")
	runtime.GC()
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	var spk SignedPreKeyRestoreParams
	if _, err := readSystemRandom(spk.X25519Private[:]); err != nil {
		t.Fatal(err)
	}
	seed := make(MLKEMSeed, 64)
	if _, err := readSystemRandom(seed); err != nil {
		t.Fatal(err)
	}
	spk.Signature = []byte("signature")
	otk := OneTimePreKeyRestoreParams{X25519Private: spk.X25519Private, MLKEMSeed: seed}
	needles := [][]byte{
		bytes.Clone(spk.X25519Private[:]), []byte(hex.EncodeToString(spk.X25519Private[:])),
		bytes.Clone(seed), []byte(hex.EncodeToString(seed)),
	}
	dir := t.TempDir()
	const calls = 100
	for _, c := range []struct {
		what string
		call func()
	}{
		{"SignedPreKeyRestoreParams.LogValue", func() { _ = spk.LogValue() }},
		{"OneTimePreKeyRestoreParams.LogValue", func() { _ = otk.LogValue() }},
	} {
		before := heapCopies(t, dir, "before", needles...)
		for range calls {
			c.call()
		}
		added := heapCopies(t, dir, "after", needles...) - before
		t.Logf("%d calls of %s add %d copies of the scalar or the seed to the heap", calls, c.what, added)
		if added >= calls/2 {
			t.Errorf("%d calls of %s add %d copies of the scalar or the seed to the heap", calls, c.what, added)
		}
	}
}

// logValueTypes returns the names of the types of the package in dir, test
// files aside, that have a method named LogValue.
func logValueTypes(t *testing.T, dir string) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv != nil && fn.Name.Name == "LogValue" {
				receiver := fn.Recv.List[0].Type
				if star, ok := receiver.(*ast.StarExpr); ok {
					receiver = star.X
				}
				names = append(names, receiver.(*ast.Ident).Name)
			}
		}
	}
	return names
}

// numberWords are the words the documents write a small count in.
var numberWords = map[int]string{1: "one", 2: "two", 3: "three", 4: "four", 5: "five", 6: "six", 7: "seven", 8: "eight", 9: "nine"}

// slog takes the LogValue of a nil pointer to a type that has one by
// calling it, and the call panics: slog recovers and writes "LogValue
// panicked" and the stack of the call in place of the value, through
// either handler. The package documentation counts the types this holds
// for, the ones of this package and of package prekey with a LogValue.
func TestSlogWritesThatLogValuePanickedForANilPointer(t *testing.T) {
	says := readSentence(t, "doc.go", foldDocument(t, "doc.go"),
		`A nil pointer to one of these (\w+) types makes slog write "LogValue panicked" and a stack in place of the value, which shows no secret\.`)[0]
	root, prekey := logValueTypes(t, "."), logValueTypes(t, "prekey")
	if says != numberWords[len(root)+len(prekey)] {
		t.Errorf("doc.go counts %s types with a LogValue, and the two packages have %v and %v", says, root, prekey)
	}
	nils := map[string]any{
		"X25519PrivateKey": (*X25519PrivateKey)(nil), "MLKEMSeed": (*MLKEMSeed)(nil),
		"StatementPrivateState":     (*StatementPrivateState)(nil),
		"SignedPreKeyRestoreParams": (*SignedPreKeyRestoreParams)(nil), "OneTimePreKeyRestoreParams": (*OneTimePreKeyRestoreParams)(nil),
	}
	for _, name := range root {
		if _, found := nils[name]; !found {
			t.Errorf("%s has a LogValue, and this test does not log a nil pointer to it", name)
		}
	}
	for name, value := range nils {
		for handler, line := range slogged(value) {
			if !strings.Contains(line, "LogValue panicked") || !strings.Contains(line, "called from") {
				t.Errorf("slog's %s, given a nil *%s, writes %.200q; want \"LogValue panicked\" and a stack", handler, name, line)
			}
		}
	}
}

// A value given to slog is copied, with each call, into the interface value
// of its attribute on the heap, where neither its LogValue nor the caller
// can clear it; of a pointer only the pointer is copied. fmt copies a value
// it is given in the same way, and a restore form it prints through a
// pointer as well, as it reads each field into an interface value. A
// hundred calls of each kind are counted in dumps of the heap, with the
// garbage collector off: each that copies adds at least a hundred copies of
// a random scalar, each that does not fewer than fifty. The documents say
// so in the sentences read here.
func TestLoggingAValueLeavesCopiesOfTheScalarAndLoggingAPointerDoesNot(t *testing.T) {
	for _, s := range []struct{ document, sentence string }{
		{"doc.go", "Give slog a pointer to such a value, not the value: a value given to slog is copied, with each call, into the interface value of its attribute on the heap, " +
			"a copy that neither LogValue nor the caller can clear; of a pointer only the pointer is copied."},
		{"doc.go", "fmt copies a value it is given in the same way, and copies the private scalar of a restore or stored form it prints through a pointer as well, " +
			"as it reads each field into an interface value, so printing one leaves copies that nobody can clear."},
		{"text.go", "Give log/slog a pointer to the key, not the key: a value given to it is copied into an interface value on the heap, which nobody can clear."},
		{"log_value.go", "Log a pointer to the parameters, not the parameters: a value given to slog is copied into the interface value of its attribute on the heap, " +
			"a copy that neither this method nor the caller can clear."},
	} {
		if !strings.Contains(foldDocument(t, s.document), s.sentence) {
			t.Errorf("%s does not say: %s", s.document, s.sentence)
		}
	}
	skipInShortMode(t, "writes eighteen dumps of the heap")
	runtime.GC()
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	var spk SignedPreKeyRestoreParams
	if _, err := readSystemRandom(spk.X25519Private[:]); err != nil {
		t.Fatal(err)
	}
	key := spk.X25519Private
	needle := bytes.Clone(key[:])
	text := slog.New(slog.NewTextHandler(io.Discard, nil))
	jsonLog := slog.New(slog.NewJSONHandler(io.Discard, nil))
	dir := t.TempDir()
	const calls = 100
	for _, c := range []struct {
		what   string
		call   func()
		copies bool
	}{
		{"slog.TextHandler given the parameters", func() { text.Info("restore", "value", spk) }, true},
		{"slog.JSONHandler given the parameters", func() { jsonLog.Info("restore", "value", spk) }, true},
		{"slog.TextHandler given a pointer to the parameters", func() { text.Info("restore", "value", &spk) }, false},
		{"slog.JSONHandler given a pointer to the parameters", func() { jsonLog.Info("restore", "value", &spk) }, false},
		{"slog given the key in slog.Any", func() { jsonLog.Info("restore", slog.Any("key", key)) }, true},
		{"slog given a pointer to the key", func() { jsonLog.Info("restore", "key", &key) }, false},
		{"fmt given the parameters", func() { _ = fmt.Sprint(spk) }, true},
		{"fmt given a pointer to the parameters", func() { _ = fmt.Sprint(&spk) }, true},
		{"fmt given the key", func() { _ = fmt.Sprint(key) }, true},
	} {
		before := heapCopies(t, dir, "before", needle)
		for range calls {
			c.call()
		}
		added := heapCopies(t, dir, "after", needle) - before
		t.Logf("%d calls, %s: %d copies of the scalar added to the heap", calls, c.what, added)
		if c.copies && added < calls {
			t.Errorf("%d calls, %s, add %d copies of the scalar to the heap, fewer than one a call", calls, c.what, added)
		}
		if !c.copies && added >= calls/2 {
			t.Errorf("%d calls, %s, add %d copies of the scalar to the heap", calls, c.what, added)
		}
	}
}
