// SPDX-License-Identifier: Apache-2.0

package prekey

import (
	"bytes"
	"crypto/rand"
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
	"regexp"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"
	"time"

	"edo.dev/ake"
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
		slog.New(newHandler(&buf)).Info("stored", "value", v)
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

// log/slog shows no private scalar and no ML-KEM seed of a stored form
// through either of its handlers, given a PrivateEpoch, a
// PrivateOneTimePreKey or a PrivateReplenishment by value or by pointer:
// each has a LogValue, a group of its fields with the masks in place of the
// private values, which slog takes in place of the encoding/json form. In
// any other shape, a slice of them or a caller's struct that holds one, the
// TextHandler formats the value with fmt and the JSONHandler with
// encoding/json, by their rules: encoding/json writes the scalars and the
// seed in full, and fmt masks them except in a field that is not exported.
func TestSlogShowsNoStoredForm(t *testing.T) {
	k := loadStoredFormKeys(t)
	secrets := map[string][]byte{
		"signed prekey scalar":   bytes.Clone(k.spkPrivate[:]),
		"one-time prekey scalar": bytes.Clone(k.otkPrivate[:]),
		"ML-KEM seed":            bytes.Clone(k.mlkemSeed),
	}
	epoch := k.privateEpoch()
	otk := k.privateOneTimePreKey()
	batch := k.privateReplenishment()
	for what, v := range map[string]any{
		"a PrivateEpoch":          epoch,
		"a *PrivateEpoch":         &epoch,
		"a PrivateOneTimePreKey":  otk,
		"a *PrivateOneTimePreKey": &otk,
		"a PrivateReplenishment":  batch,
		"a *PrivateReplenishment": &batch,
	} {
		for handler, line := range slogged(v) {
			if name := loggedSecret(line, secrets); name != "" {
				t.Errorf("slog's %s, given %s, shows the %s: %s", handler, what, name, line)
			}
			if !strings.Contains(line, "X25519PrivateKey(…)") || !strings.Contains(line, "MLKEMSeed(…)") {
				t.Errorf("slog's %s, given %s, shows no mask: %s", handler, what, line)
			}
		}
	}
	scalar := map[string][]byte{"signed prekey scalar": secrets["signed prekey scalar"]}
	type exported struct{ Epoch PrivateEpoch }
	type unexported struct{ epoch PrivateEpoch }
	for _, c := range []struct {
		what           string
		value          any
		text, jsonForm bool // whether each handler shows the scalar
	}{
		{"a []PrivateEpoch", []PrivateEpoch{epoch}, false, true},
		{"an []any of the epoch", []any{epoch}, false, true},
		{"a caller's struct with the epoch in an exported field", exported{epoch}, false, true},
		{"a caller's struct with the epoch in a field that is not exported", unexported{epoch}, true, false},
	} {
		lines := slogged(c.value)
		for handler, want := range map[string]bool{"TextHandler": c.text, "JSONHandler": c.jsonForm} {
			if shows := loggedSecret(lines[handler], scalar) != ""; shows != want {
				t.Errorf("slog's %s, given %s, shows the scalar: %v, want %v", handler, c.what, shows, want)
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
// slices, a slice's elements keyed by their index: the private scalars and
// the ML-KEM seeds as their masks, a time as itself, a byte slice as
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
		case field.Type == reflect.TypeFor[ake.X25519PrivateKey]():
			out[path] = slog.StringValue(privateKeyShown)
		case field.Type == reflect.TypeFor[ake.MLKEMSeed]():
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
// stored form given by value and through a pointer, to be a group that
// holds exactly the fields fieldsShown gives for it, each with its value.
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

// The LogValue of a stored form is a group of its fields by their names,
// every one of them with its value, the one-time prekeys a group keyed by
// their index, with the masks in place of the private scalars and the
// ML-KEM seeds. The values compared differ where a group could show one in
// place of another: a one-time prekey's ID and the ID of its signed
// prekey, a batch's ID and the ID of its epoch.
func TestStoredFormLogValueIsAGroupOfItsFields(t *testing.T) {
	k := loadStoredFormKeys(t)
	epoch, otk, batch := k.privateEpoch(), k.privateOneTimePreKey(), k.privateReplenishment()
	second := k.privateOneTimePreKey()
	second.Record.ID = ake.OneTimePreKeyID{}
	epoch.OneTimePreKeys = append(epoch.OneTimePreKeys, second)
	if otk.Record.ID.String() == otk.Record.SignedPreKeyID.String() || batch.BatchID.String() == batch.EpochID.String() || epoch.SignParams.Timestamp.IsZero() {
		t.Fatal("the stored forms hold values that a group could show in place of one another, so the test would compare nothing there")
	}
	for _, v := range []any{epoch, otk, batch} {
		checkLogValueShowsEveryField(t, v)
	}
}

// The LogValue of a stored form reads no byte of a private scalar or an
// ML-KEM seed, so a call leaves no copy of one on the heap: a hundred calls
// add fewer than fifty copies of a random scalar and a random seed, each as
// its bytes or as its text in hexadecimal, to a dump of the heap, with the
// garbage collector off so that no copy is collected before the dump. A
// dump of the heap does not
// show a goroutine's stack, where the method's receiver lies, and where a
// copy of a one-time prekey taken while building the group would lie:
// whether the method clears the first, and whether it takes the second, no
// dump shows.
func TestStoredFormLogValueLeavesNoCopyOfTheScalar(t *testing.T) {
	skipInShortMode(t, "writes six dumps of the heap")
	runtime.GC()
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	var scalar ake.X25519PrivateKey
	if _, err := rand.Read(scalar[:]); err != nil {
		t.Fatal(err)
	}
	seed := make(ake.MLKEMSeed, 64)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	otk := PrivateOneTimePreKey{X25519Private: scalar, MLKEMSeed: seed}
	epoch := PrivateEpoch{SignedPreKeyPrivate: scalar, OneTimePreKeys: []PrivateOneTimePreKey{otk}}
	batch := PrivateReplenishment{OneTimePreKeys: []PrivateOneTimePreKey{otk}}
	needles := [][]byte{
		bytes.Clone(scalar[:]), []byte(hex.EncodeToString(scalar[:])),
		bytes.Clone(seed), []byte(hex.EncodeToString(seed)),
	}
	dir := t.TempDir()
	const calls = 100
	for _, c := range []struct {
		what string
		call func()
	}{
		{"PrivateEpoch.LogValue", func() { _ = epoch.LogValue() }},
		{"PrivateOneTimePreKey.LogValue", func() { _ = otk.LogValue() }},
		{"PrivateReplenishment.LogValue", func() { _ = batch.LogValue() }},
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

// slog takes the LogValue of a nil pointer to a stored form by calling it,
// and the call panics: slog recovers and writes "LogValue panicked" and the
// stack of the call in place of the value, through either handler. The
// package documentation says so, and counts the stored forms whose
// LogValue slog takes: the types of the package with one.
func TestSlogWritesThatLogValuePanickedForANilPointer(t *testing.T) {
	doc := foldedComments(t, "doc.go")
	if sentence := `A nil pointer to one makes slog write "LogValue panicked" and a stack in place of the value, which shows no secret.`; !strings.Contains(doc, sentence) {
		t.Errorf("doc.go does not say: %s", sentence)
	}
	found := regexp.MustCompile(`The slog\.TextHandler and slog\.JSONHandler of log/slog mask them when the value of an attribute is one of the (\w+) or a pointer to one`).FindStringSubmatch(doc)
	types := logValueTypes(t)
	if found == nil || found[1] != map[int]string{1: "one", 2: "two", 3: "three", 4: "four", 5: "five"}[len(types)] {
		t.Errorf("doc.go counts the stored forms with a LogValue as %v, and the package has %v", found, types)
	}
	nils := map[string]any{
		"PrivateEpoch": (*PrivateEpoch)(nil), "PrivateOneTimePreKey": (*PrivateOneTimePreKey)(nil), "PrivateReplenishment": (*PrivateReplenishment)(nil),
	}
	for _, name := range types {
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

// logValueTypes returns the names of the types of this package, test files
// aside, that have a method named LogValue.
func logValueTypes(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob("*.go")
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

// A stored form given to slog by value is copied, with each call, into the
// interface value of its attribute on the heap, where neither its LogValue
// nor the caller can clear it; through a pointer only the pointer is
// copied. A hundred calls of each kind are counted in dumps of the heap,
// with the garbage collector off: each that copies adds at least a hundred
// copies of a random scalar, each that does not fewer than fifty. The
// documents say so in the sentences read here.
func TestLoggingAStoredFormLeavesCopiesOfTheScalarAndLoggingAPointerDoesNot(t *testing.T) {
	for _, s := range []struct{ document, sentence string }{
		{"doc.go", "Give slog a pointer to a stored form, not the form: a value given to slog is copied, with each call, into the interface value of its attribute on the heap, " +
			"a copy that neither LogValue nor the caller can clear."},
		{"log_value.go", "Log a pointer to the epoch, not the epoch: a value given to slog is copied into the interface value of its attribute on the heap, " +
			"a copy that neither this method nor the caller can clear."},
	} {
		if !strings.Contains(foldedComments(t, s.document), s.sentence) {
			t.Errorf("%s does not say: %s", s.document, s.sentence)
		}
	}
	skipInShortMode(t, "writes twelve dumps of the heap")
	runtime.GC()
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	var scalar ake.X25519PrivateKey
	if _, err := rand.Read(scalar[:]); err != nil {
		t.Fatal(err)
	}
	otk := PrivateOneTimePreKey{X25519Private: scalar}
	epoch := PrivateEpoch{SignedPreKeyPrivate: scalar}
	needle := bytes.Clone(scalar[:])
	text := slog.New(slog.NewTextHandler(io.Discard, nil))
	jsonLog := slog.New(slog.NewJSONHandler(io.Discard, nil))
	dir := t.TempDir()
	const calls = 100
	for _, c := range []struct {
		what   string
		call   func()
		copies bool
	}{
		{"slog.TextHandler given a PrivateEpoch", func() { text.Info("stored", "epoch", epoch) }, true},
		{"slog.JSONHandler given a PrivateEpoch", func() { jsonLog.Info("stored", "epoch", epoch) }, true},
		{"slog given a PrivateOneTimePreKey in slog.Any", func() { jsonLog.Info("stored", slog.Any("otk", otk)) }, true},
		{"slog.TextHandler given a *PrivateEpoch", func() { text.Info("stored", "epoch", &epoch) }, false},
		{"slog.JSONHandler given a *PrivateEpoch", func() { jsonLog.Info("stored", "epoch", &epoch) }, false},
		{"slog given a *PrivateOneTimePreKey in slog.Any", func() { jsonLog.Info("stored", slog.Any("otk", &otk)) }, false},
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
