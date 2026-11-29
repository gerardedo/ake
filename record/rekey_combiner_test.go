// SPDX-License-Identifier: Apache-2.0

package record

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"edo.dev/ake/internal/labels"
	"edo.dev/ake/internal/linkseam"
)

// The rekey combiner of SPEC.md section 11, held against a computation of
// it with crypto/hmac and crypto/sha512 alone: every intermediate value the
// specification names is recomputed here, so the test needs nothing from
// deriveRekeyMaterial but its two outputs.

// rekeyFieldLabels are the labels of the four HMACs of the combiner that
// take a 48-byte field after the label: the two commitments and the two
// shares, in the order the specification lists them.
var rekeyFieldLabels = []string{rekeyCQLabel, rekeyCHLabel, rekeyTQLabel, rekeyTHLabel}

// rekeyOutputLabels are the labels of the two HMACs under the combined key.
var rekeyOutputLabels = []string{rekeyERLabel, rekeyRSLabel}

// combinerTrace is every value the combiner computes, for one carried
// secret, one rekey input, one binding and one epoch.
type combinerTrace struct {
	contextAAD                 []byte
	x, cq, ch, tq, th, p       [48]byte
	epochRoot, nextRekeySecret [32]byte
}

// referenceHMAC is HMAC-SHA-384 under key of the concatenation of parts, as
// crypto/hmac computes it.
func referenceHMAC(key []byte, parts ...[]byte) (out [48]byte) {
	mac := hmac.New(sha512.New384, key)
	for _, part := range parts {
		mac.Write(part)
	}
	copy(out[:], mac.Sum(nil))
	return out
}

// referenceAAD frames each field with its length as a 32-bit big-endian
// number, as SPEC.md section 2 defines AAD.
func referenceAAD(fields ...[]byte) []byte {
	var out []byte
	for _, field := range fields {
		out = binary.BigEndian.AppendUint32(out, uint32(len(field)))
		out = append(out, field...)
	}
	return out
}

// referenceCombiner computes the combiner as SPEC.md section 11 writes it,
// for the carried secret q and the rekey input h, at binding and at the
// epoch the rekey leads to.
func referenceCombiner(q, h *[32]byte, binding [48]byte, epoch uint32) combinerTrace {
	var tr combinerTrace
	tr.contextAAD = referenceAAD([]byte(rekeyContextLabel), binding[:], binary.BigEndian.AppendUint32(nil, epoch))
	tr.x = sha512.Sum384(tr.contextAAD)
	tr.cq = referenceHMAC(q[:], []byte(rekeyCQLabel), tr.x[:])
	tr.ch = referenceHMAC(h[:], []byte(rekeyCHLabel), tr.x[:])
	tr.tq = referenceHMAC(q[:], []byte(rekeyTQLabel), tr.ch[:])
	tr.th = referenceHMAC(h[:], []byte(rekeyTHLabel), tr.cq[:])
	for i := range tr.p {
		tr.p[i] = tr.tq[i] ^ tr.th[i]
	}
	key := referenceHMAC(tr.p[:], []byte(rekeyERLabel))
	copy(tr.epochRoot[:], key[:32])
	key = referenceHMAC(tr.p[:], []byte(rekeyRSLabel))
	copy(tr.nextRekeySecret[:], key[:32])
	return tr
}

// stackCombinedKey returns the combined key P of the combiner, computed
// with the package's own HMAC, which, unlike crypto/hmac, leaves no pad of
// its key on the heap: a test that looks for those pads there computes P
// with it.
func stackCombinedKey(q, h *[32]byte, binding [48]byte, epoch uint32) (p [48]byte) {
	x := sha512.Sum384(referenceAAD([]byte(rekeyContextLabel), binding[:], binary.BigEndian.AppendUint32(nil, epoch)))
	var cq, ch, tq, th [48]byte
	hmacSHA384Field(q[:], rekeyCQLabel, &x, &cq)
	hmacSHA384Field(h[:], rekeyCHLabel, &x, &ch)
	hmacSHA384Field(q[:], rekeyTQLabel, &ch, &tq)
	hmacSHA384Field(h[:], rekeyTHLabel, &cq, &th)
	for i := range p {
		p[i] = tq[i] ^ th[i]
	}
	clear(cq[:])
	clear(ch[:])
	clear(tq[:])
	clear(th[:])
	return p
}

// combinerOutputs runs deriveRekeyMaterial and returns its two outputs.
func combinerOutputs(t *testing.T, q, h [32]byte, binding [48]byte, epoch uint32) (root, next [32]byte) {
	t.Helper()
	if err := deriveRekeyMaterial(&q, &h, binding, epoch, &root, &next); err != nil {
		t.Fatal(err)
	}
	return root, next
}

// hmacSHA384Field is HMAC-SHA-384 of a label followed by a 48-byte field,
// as crypto/hmac computes it, for every label of the combiner and for labels
// of 0 and of 80 bytes, the longest that leaves room for the field in one
// block; it panics on a longer label rather than cut it.
func TestHMACOfALabelAndAFieldIsHMACAsDefined(t *testing.T) {
	long := strings.Repeat("l", hmacLabelBlock-48)
	for _, label := range append(slices.Clone(rekeyFieldLabels), rekeyERLabel, rekeyRSLabel, rekeySXLabel, rekeyContextLabel, "", long) {
		for range 8 {
			key, field := randomSecret(t), randomDigest(t)
			var got [48]byte
			hmacSHA384Field(key[:], label, &field, &got)
			if want := referenceHMAC(key[:], []byte(label), field[:]); got != want {
				t.Errorf("a label of %d bytes: %x, and crypto/hmac gives %x", len(label), got, want)
			}
		}
	}
	key, field := randomSecret(t), randomDigest(t)
	var out [48]byte
	panicked := func() (p any) {
		defer func() { p = recover() }()
		hmacSHA384Field(key[:], long+"l", &field, &out)
		return nil
	}()
	if panicked == nil {
		t.Error("a label that leaves less than 48 bytes of the block for the field did not panic")
	}
}

// deriveRekeyMaterial gives the epoch root and the next rekey secret the
// specification's formulas give, for random carried secrets, rekey inputs,
// bindings and epochs, the largest epoch included.
func TestRekeyCombinerIsTheSpecifiedConstruction(t *testing.T) {
	epochs := []uint32{1, 2, maxEpoch}
	for range 16 {
		var e [4]byte
		if _, err := rand.Read(e[:]); err != nil {
			t.Fatal(err)
		}
		epochs = append(epochs, binary.BigEndian.Uint32(e[:])&maxEpoch)
	}
	for _, epoch := range epochs {
		q, h, binding := randomSecret(t), randomSecret(t), randomDigest(t)
		want := referenceCombiner(&q, &h, binding, epoch)
		if len(want.contextAAD) != 4+len(rekeyContextLabel)+4+48+4+4 {
			t.Fatalf("the framed context is %d bytes", len(want.contextAAD))
		}
		root, next := combinerOutputs(t, q, h, binding, epoch)
		if root != want.epochRoot || next != want.nextRekeySecret {
			t.Fatalf("epoch %d: deriveRekeyMaterial gives %x and %x, and the specification %x and %x", epoch, root, next, want.epochRoot, want.nextRekeySecret)
		}
	}
}

// The combined key P is not XOR-separable in the carried secret and the
// rekey input: the sum over a square of inputs is not zero. The same holds
// for the two outputs (TestRekeyMaterialIsNotXORSeparable).
func TestRekeyCombinerKeyIsNotXORSeparable(t *testing.T) {
	binding := randomDigest(t)
	q1, q2 := randomSecret(t), randomSecret(t)
	h1, h2 := randomSecret(t), randomSecret(t)
	p := func(q, h [32]byte) [48]byte { return referenceCombiner(&q, &h, binding, 1).p }
	square := [4][48]byte{p(q1, h1), p(q1, h2), p(q2, h1), p(q2, h2)}
	var sum [48]byte
	for _, v := range square {
		for i, b := range v {
			sum[i] ^= b
		}
	}
	if sum == ([48]byte{}) {
		t.Fatal("the combined key is XOR-separable in the carried secret and the rekey input")
	}
}

// Exchanging the carried secret and the rekey input changes the combined
// key, as it changes both outputs (TestRekeyMaterialTellsCarriedFromInput).
func TestRekeyCombinerKeyTellsCarriedFromInput(t *testing.T) {
	binding := randomDigest(t)
	q, h := randomSecret(t), randomSecret(t)
	if referenceCombiner(&q, &h, binding, 1).p == referenceCombiner(&h, &q, binding, 1).p {
		t.Fatal("exchanging the carried secret and the rekey input left the combined key unchanged")
	}
}

// Equal inputs give a combined key that is not zero, and outputs that are
// not those of a zero combined key: the four labels under the two inputs
// are pairwise distinct, so the two shares do not cancel.
func TestRekeyCombinerOfEqualInputsIsNotZero(t *testing.T) {
	binding := randomDigest(t)
	k := randomSecret(t)
	tr := referenceCombiner(&k, &k, binding, 1)
	if tr.p == ([48]byte{}) {
		t.Fatal("equal inputs gave a zero combined key")
	}
	root, next := combinerOutputs(t, k, k, binding, 1)
	var zero [32]byte
	for _, label := range rekeyOutputLabels {
		if constant := referenceHMAC(zero[:], []byte(label)); root == [32]byte(constant[:32]) || next == [32]byte(constant[:32]) {
			t.Fatalf("equal inputs gave an output of a zero combined key, the HMAC of %q", label)
		}
	}
}

// The labels have the shape the construction needs and the lengths the
// specification states: the four that take a field are pairwise distinct
// and of one length, and leave room for the field in one block; the two
// under the combined key differ; the label of the public HMAC after the
// shares has the length of the four and differs from every other; and none
// is a label the package or a Session uses for anything else.
func TestRekeyCombinerLabels(t *testing.T) {
	for i, a := range rekeyFieldLabels {
		if len(a) != len(rekeyFieldLabels[0]) {
			t.Errorf("%q is %d bytes, and %q %d", a, len(a), rekeyFieldLabels[0], len(rekeyFieldLabels[0]))
		}
		if len(a)+48 > hmacLabelBlock {
			t.Errorf("%q and a 48-byte field are longer than one block", a)
		}
		for _, b := range rekeyFieldLabels[i+1:] {
			if a == b {
				t.Errorf("two field labels are both %q", a)
			}
		}
	}
	if rekeyERLabel == rekeyRSLabel {
		t.Error("the two output labels are equal")
	}
	checkStatedNumbers(t, "SPEC.md", foldDocument(t, "../SPEC.md"), []statedNumber{
		{`The context label is (\d+) bytes and the (\w+) other labels of the combiner (\d+) bytes each`, []string{decimal(len(rekeyContextLabel)), wordsFor(t, len(rekeyOutputLabels)+len(rekeyFieldLabels)+1), decimal(len(rekeyCQLabel))}},
	})
	for _, label := range append(append(slices.Clone(rekeyOutputLabels), rekeyFieldLabels...), rekeySXLabel) {
		if len(label) != len(rekeyCQLabel) {
			t.Errorf("%q is %d bytes; the specification states one length for the seven", label, len(label))
		}
	}
	for _, label := range append(append(slices.Clone(rekeyOutputLabels), rekeyFieldLabels...), rekeyContextLabel) {
		if label == rekeySXLabel {
			t.Errorf("the public HMAC's label is %q, a label of the combiner", label)
		}
	}

	// Every label literal of the package's source, each with its count, and
	// the labels a Session reserves.
	counts := map[string]int{}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			if literal, ok := n.(*ast.BasicLit); ok && literal.Kind == token.STRING {
				if value, err := strconv.Unquote(literal.Value); err == nil && strings.HasPrefix(value, "ake-") {
					counts[value]++
				}
			}
			return true
		})
	}
	for _, label := range []string{labels.RecordRootExport, linkseam.ChannelTagExport, linkseam.RefusalExport, linkseam.RootExport, linkseam.RekeyInputExport} {
		counts[label]++
	}
	for _, label := range append(append(slices.Clone(rekeyFieldLabels), rekeyOutputLabels...), rekeyContextLabel, rekeySXLabel) {
		if counts[label] != 1 {
			t.Errorf("%q is written %d times among the labels of the package and of a Session; want once", label, counts[label])
		}
	}
}

// A zero carried secret and a zero rekey input give defined outputs that
// are not zero and differ from each other, and a change of any one of the
// carried secret, the rekey input, the binding or the epoch changes both
// outputs.
func TestRekeyCombinerInputs(t *testing.T) {
	binding := randomDigest(t)
	q, h := randomSecret(t), randomSecret(t)
	var zero [32]byte
	seen := map[[32]byte]string{}
	for _, c := range []struct {
		name string
		q, h [32]byte
	}{
		{"a zero carried secret", zero, h},
		{"a zero rekey input", q, zero},
		{"both zero", zero, zero},
		{"neither zero", q, h},
	} {
		root, next := combinerOutputs(t, c.q, c.h, binding, 1)
		want := referenceCombiner(&c.q, &c.h, binding, 1)
		if root != want.epochRoot || next != want.nextRekeySecret {
			t.Errorf("%s: the outputs are not those the specification gives", c.name)
		}
		for _, out := range [][32]byte{root, next} {
			if out == zero {
				t.Errorf("%s gave a zero output", c.name)
			}
			if other, ok := seen[out]; ok {
				t.Errorf("%s gave an output %s gave too", c.name, other)
			}
			seen[out] = c.name
		}
	}

	root, next := combinerOutputs(t, q, h, binding, 7)
	changes := func(what string, r, n [32]byte) {
		t.Helper()
		if r == root || n == next {
			t.Errorf("a change of %s left an output unchanged", what)
		}
	}
	flip := func(v [32]byte, at int) [32]byte {
		v[at] ^= 1 << (at % 8)
		return v
	}
	for _, at := range []int{0, 13, 31} {
		r, n := combinerOutputs(t, flip(q, at), h, binding, 7)
		changes("byte "+strconv.Itoa(at)+" of the carried secret", r, n)
		r, n = combinerOutputs(t, q, flip(h, at), binding, 7)
		changes("byte "+strconv.Itoa(at)+" of the rekey input", r, n)
	}
	for _, at := range []int{0, 13, 31, 47} {
		changed := binding
		changed[at] ^= 1 << (at % 8)
		r, n := combinerOutputs(t, q, h, changed, 7)
		changes("byte "+strconv.Itoa(at)+" of the binding", r, n)
	}
	for _, epoch := range []uint32{6, 8, 7 | 1<<8, 7 | 1<<16, 7 | 1<<24} {
		r, n := combinerOutputs(t, q, h, binding, epoch)
		changes("the epoch to "+strconv.FormatUint(uint64(epoch), 10), r, n)
	}
	if !bytes.Equal(referenceAAD([]byte("a"), []byte("bc")), []byte{0, 0, 0, 1, 'a', 0, 0, 0, 2, 'b', 'c'}) {
		t.Fatal("referenceAAD does not frame its fields as section 2 defines")
	}
}

// combinerStatements returns the statements of deriveRekeyMaterial's body,
// as record.go declares it, leaving out declarations of variables without
// values, which run no code of their own. A declaration that gives a value
// runs the code of that value and is kept.
func combinerStatements(t *testing.T, path string) []ast.Stmt {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	for _, decl := range file.Decls {
		f, ok := decl.(*ast.FuncDecl)
		if !ok || f.Recv != nil || f.Name.Name != "deriveRekeyMaterial" {
			continue
		}
		var statements []ast.Stmt
		for _, s := range f.Body.List {
			if !declaresWithoutValues(s) {
				statements = append(statements, s)
			}
		}
		return statements
	}
	t.Fatalf("%s declares no deriveRekeyMaterial", path)
	return nil
}

// declaresWithoutValues reports whether s declares variables and gives
// none of them a value.
func declaresWithoutValues(s ast.Stmt) bool {
	d, ok := s.(*ast.DeclStmt)
	if !ok {
		return false
	}
	g, ok := d.Decl.(*ast.GenDecl)
	if !ok || g.Tok != token.VAR {
		return false
	}
	for _, spec := range g.Specs {
		if v, ok := spec.(*ast.ValueSpec); !ok || len(v.Values) != 0 {
			return false
		}
	}
	return true
}

// statementCall returns the call a statement makes, alone or as the value
// it assigns, and nil for any other statement.
func statementCall(s ast.Stmt) *ast.CallExpr {
	switch s := s.(type) {
	case *ast.ExprStmt:
		call, _ := s.X.(*ast.CallExpr)
		return call
	case *ast.AssignStmt:
		if len(s.Rhs) == 1 {
			call, _ := s.Rhs[0].(*ast.CallExpr)
			return call
		}
	}
	return nil
}

// callsWith reports whether call calls the function named fn with, as its
// argument at index arg, the identifier or string literal want.
func callsWith(call *ast.CallExpr, fn string, arg int, want string) bool {
	if call == nil {
		return false
	}
	if name, ok := call.Fun.(*ast.Ident); !ok || name.Name != fn || len(call.Args) <= arg {
		return false
	}
	switch a := call.Args[arg].(type) {
	case *ast.Ident:
		return a.Name == want
	case *ast.BasicLit:
		return a.Kind == token.STRING && a.Value == strconv.Quote(want)
	}
	return false
}

// takesPublicX reports whether call's argument at index arg is &x, the
// public context of the combiner.
func takesPublicX(call *ast.CallExpr, arg int) bool {
	if len(call.Args) <= arg {
		return false
	}
	if s, ok := call.Args[arg].(*ast.SliceExpr); ok {
		x, ok := s.X.(*ast.Ident)
		return ok && x.Name == "x" && s.Low == nil && s.High == nil && s.Max == nil
	}
	u, ok := call.Args[arg].(*ast.UnaryExpr)
	if !ok || u.Op != token.AND {
		return false
	}
	x, ok := u.X.(*ast.Ident)
	return ok && x.Name == "x"
}

// publicHMACsFollow returns why the two public HMACs of the combiner are
// not where SPEC.md sections 11 and 17 put them in statements, or "" when
// they are: the HMAC under the public X of rekeySXLabel and the field X is
// the statement right after the share under the rekey input, and the HMAC
// of the empty label under X right after the next rekey secret.
func publicHMACsFollow(statements []ast.Stmt) string {
	follows := func(after func(*ast.CallExpr) bool, then func(*ast.CallExpr) bool, what string) string {
		for i, s := range statements {
			if !after(statementCall(s)) {
				continue
			}
			if i+1 < len(statements) && then(statementCall(statements[i+1])) {
				return ""
			}
			return what + " is not the statement right after it"
		}
		return what + ": the HMAC it follows is not in deriveRekeyMaterial"
	}
	shareUnderInput := func(c *ast.CallExpr) bool {
		return callsWith(c, "hmacSHA384Field", 1, "rekeyTHLabel")
	}
	publicField := func(c *ast.CallExpr) bool {
		return callsWith(c, "hmacSHA384Field", 1, "rekeySXLabel") && takesPublicX(c, 0) && takesPublicX(c, 2)
	}
	nextRekeySecret := func(c *ast.CallExpr) bool {
		return callsWith(c, "hmacSHA384Label", 1, "rekeyRSLabel")
	}
	publicLabel := func(c *ast.CallExpr) bool {
		return callsWith(c, "hmacSHA384Label", 1, "") && takesPublicX(c, 0)
	}
	if why := follows(shareUnderInput, publicField,
		"the HMAC under X of rekeySXLabel and the field X, after the share under the rekey input,"); why != "" {
		return why
	}
	return follows(nextRekeySecret, publicLabel,
		"the HMAC of the empty label under X, after the next rekey secret,")
}

// The two HMACs under the public context that overwrite what the secret
// HMACs before them leave on the stack run where the documents say: the
// one with a field right after the share under the rekey input, the one
// of the empty label right after the next rekey secret. A combiner that
// dropped or moved either would compute the same outputs, which no other
// test of the package tells apart.
func TestRekeyCombinerRunsItsPublicHMACsInPlace(t *testing.T) {
	if why := publicHMACsFollow(combinerStatements(t, "record.go")); why != "" {
		t.Errorf("deriveRekeyMaterial: %s", why)
	}
}
