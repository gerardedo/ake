// SPDX-License-Identifier: Apache-2.0

package ake_test

import (
	"errors"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// documentedPackages are the packages whose API the documents name, by the
// qualifier the documents write before a name.
var documentedPackages = map[string]string{
	"ake":       "edo.dev/ake",
	"prekey":    "edo.dev/ake/prekey",
	"record":    "edo.dev/ake/record",
	"reference": "edo.dev/ake/internal/reference",
}

// notationWords are compound words the documents write that have the shape
// of an exported Go name and are not one: the specification's own names
// for values and inputs, which its formulas define, and names of other
// software. Each is listed with what it is. A word listed here that no
// document writes fails the test, so the list holds nothing stale.
var notationWords = map[string]string{
	"X3DH":        "the Signal key agreement protocol",
	"ProVerif":    "the protocol verifier the formal models are written for",
	"CryptoVerif": "the computational verifier the mechanized games are written for",
	"TeX":         "the source language of the computational manuscript",

	"CallerAppInfo": "SPEC.md: the application info a caller gives for an envelope",
	"EnvelopeAAD":   "SPEC.md: the associated data of an envelope's record",
	"CallerAAD":     "SPEC.md: the associated data a caller gives with a record",
	"EffectiveAAD":  "SPEC.md: the associated data a record is sealed under",

	"EnvelopeSignatureInput": "SPEC.md: what the initiator of an envelope signs",
	"EnvelopeConsumed":       "formal/proverif/README.md:the event of the three Envelope models at which the recipient consumes a one-time prekey",
	"EnvelopeSealed":         "formal/proverif/README.md:the event of the Envelope models at which the initiator has signed the envelope content",
	"ReleaseOneTimeSecrets":  "formal/proverif/README.md:the event of the forward-secrecy model that releases both one-time private contributions",

	"ReceiverOpened":    "formal/proverif/README.md:the event of the handshake models at which the receiver has opened the first record",
	"ReceiverExported":  "formal/proverif/README.md:the event of the unconfirmed-export model at which the receiver has taken its export",
	"TrustedAcceptTail": "formal/proverif/README.md:the process of the insider model that mirrors the receiver role of the shared model",
	"SharedResponder":   "formal/proverif/README.md:the process of the insider model that mirrors the responder of the shared model",
	"ResponderOnce":     "formal/proverif/README.md:the process of the dual-role model that mirrors the responder of the shared model",

	"ResponderRolledBack": "formal/proverif/README.md:the process of the rollback model that mirrors the responder of the shared model",
	"ResponderLife":       "formal/proverif/README.md:the process of the rollback model that runs one life of the responder",
	"ExportResponder":     "formal/proverif/README.md:the process of the unconfirmed-export model that mirrors the responder of the shared model",
	"EnvelopeRecipient":   "formal/proverif/README.md:the process of each Envelope model that mirrors the responder of the shared model",

	"I2RChain":   "SPEC.md: the initiator-to-responder chain key of a record epoch",
	"R2IChain":   "SPEC.md: the responder-to-initiator chain key of a record epoch",
	"NextChain":  "SPEC.md: the chain key that follows a message key",
	"RekeyInput": "SPEC.md: the export a rekey takes from its handshake",
	"ChannelAAD": "SPEC.md: the associated data of a channel record",
	"LinkRoot":   "SPEC.md: the export a Link's channel is derived from",
	"RefusalKey": "SPEC.md: the key of a refusal's code",
	"RefusalMAC": "SPEC.md: the code of a refusal",

	"CertificateBody": "SPEC.md: the canonical body of a statement-key certificate",
}

// fileSuffixes end a dotted word that names a file, not a member.
var fileSuffixes = []string{"md", "go", "json", "gob", "pv", "pvl", "py", "sh", "yml", "cff", "mod", "sum", "txt", "html"}

// dottedWord finds a Go name with the names that follow it behind dots.
var dottedWord = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*`)

// compoundName matches a word written as an exported Go name of more than
// one part, such as MaxSkip, ErrUsage or NewLink: a capital, small letters
// or digits, and at least one further capital. A single capitalised word,
// such as Seal, Link or Bundle, is also an English word and is not read as
// a name unless a type stands before it or a member behind it.
var compoundName = regexp.MustCompile(`^[A-Z][a-z0-9]+(?:[A-Z][a-z0-9]*)+$`)

// testName matches the name of a test, a fuzz target, a benchmark or an
// example as the go tool finds them.
var testName = regexp.MustCompile(`^(?:Test|Fuzz|Benchmark|Example)[A-Z_]`)

func exported(name string) bool { return name != "" && 'A' <= name[0] && name[0] <= 'Z' }

// apiDocuments returns every document of the module that names its API:
// every Markdown file and every doc.go under the tree, except the guides of
// the computational manuscript, mechanized computational games and temporal
// model. Those guides index mathematical labels and the models' own names,
// such as the temporal model's TLA+ operators, which the public-API
// vocabulary rules would misread as Go names; the few public API names those
// guides also mention are not checked here.
func apiDocuments(t *testing.T) []string {
	t.Helper()
	var documents []string
	err := filepath.WalkDir(".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			switch filepath.ToSlash(path) {
			case "formal/computational", "formal/cryptoverif", "formal/temporal":
				return filepath.SkipDir
			}
			if name := entry.Name(); path != "." && (strings.HasPrefix(name, ".") || name == "testdata") {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(path, ".md") || entry.Name() == "doc.go" {
			documents = append(documents, filepath.ToSlash(path))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return documents
}

// documentProse returns the text of a document in which names are looked
// for. Of a Markdown file that is everything outside its fenced blocks,
// which hold formulas, layouts and code that is compiled elsewhere. Of a
// Go file it is the comments, without the lines a tab indents as code.
func documentProse(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(path, ".go") {
		return regexp.MustCompile("(?s)```.*?```").ReplaceAllString(string(raw), "")
	}
	var prose []string
	for _, line := range strings.Split(string(raw), "\n") {
		rest, found := strings.CutPrefix(strings.TrimSpace(line), "//")
		if found && !strings.HasPrefix(rest, "\t") {
			prose = append(prose, rest)
		}
	}
	return strings.Join(prose, "\n")
}

// testFunctions returns the names of the tests, fuzz targets, benchmarks
// and examples of every package under the tree.
func testFunctions(t *testing.T) map[string]bool {
	t.Helper()
	names := map[string]bool{}
	err := filepath.WalkDir(".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !strings.HasSuffix(path, "_test.go") {
			return err
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		for _, decl := range file.Decls {
			if function, ok := decl.(*ast.FuncDecl); ok && function.Recv == nil {
				names[function.Name.Name] = true
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return names
}

// loadDocumentedPackages type-checks the documented packages from their
// source and returns them by qualifier.
func loadDocumentedPackages(t *testing.T) map[string]*types.Package {
	t.Helper()
	source := importer.ForCompiler(token.NewFileSet(), "source", nil)
	packages := map[string]*types.Package{}
	for qualifier, path := range documentedPackages {
		pkg, err := source.Import(path)
		if err != nil {
			t.Fatalf("loading %s: %v", path, err)
		}
		packages[qualifier] = pkg
	}
	return packages
}

// memberOf finds an exported field or method named member in the exported
// types of pkg, or in the one named typeName when that is not empty.
func memberOf(pkg *types.Package, typeName, member string) bool {
	scope := pkg.Scope()
	for _, name := range scope.Names() {
		object, isType := scope.Lookup(name).(*types.TypeName)
		if !isType || !object.Exported() || (typeName != "" && name != typeName) {
			continue
		}
		if found, _, _ := types.LookupFieldOrMethod(object.Type(), true, pkg, member); found != nil {
			return true
		}
	}
	return false
}

// conformanceInTree reports whether the conformance module, which has a
// go.mod of its own, is in the tree. The zip of this module leaves it out,
// as it leaves out every folder with a go.mod of its own, so the tests of
// the module as the go command fetches it run without it.
func conformanceInTree(t *testing.T) bool {
	t.Helper()
	_, err := os.Stat(filepath.Join("conformance", "go.mod"))
	switch {
	case err == nil:
		return true
	case errors.Is(err, fs.ErrNotExist):
		return false
	}
	t.Fatal(err)
	return false
}

// conformanceAttribution matches the end of the text before a name that a
// document gives to the conformance module, as in (`conformance`:
// `TestName`): the module's name, a colon and the space before the name.
var conformanceAttribution = regexp.MustCompile("`?conformance`?:\\s+`?$")

// attributedToConformance reports whether the name that starts at start in
// prose is written right behind the conformance module's name and a colon.
func attributedToConformance(prose string, start int) bool {
	return conformanceAttribution.MatchString(prose[max(0, start-32):start])
}

// Every name of the Go API that a document writes exists. The documents
// are SPEC.md, the README, every other Markdown file under the tree and
// every doc.go; the API is that of packages ake, prekey and record, and of
// internal/reference for the documents in its directory.
//
// A word is read as a name of the API in four cases, in backticks or not:
//
//   - behind a package qualifier, as ake.Accept or record.Link.Seal: the
//     package has the name, and the type the member;
//   - a capitalised word with a capitalised member behind it, as
//     Rotation.Publish: some package has the type, and the type the member;
//   - a compound capitalised word, as MaxSkip, ErrUsage or NewLink: some
//     package has it, or some exported type has it as a field or a method;
//   - the name of a test, a fuzz target, a benchmark or an example: some
//     package under the tree has that function, or the conformance module
//     is not in the tree, as in the module's zip, and the document writes
//     the name right behind the module's name and a colon.
//
// What is not read: a single capitalised word, which is English as often
// as it is a name, and which TestDocumentsNameExistingAPIBySingleWords
// reads where a document marks it as one; a word behind any other
// qualifier, as in time.Duration or opts.MaxSkip, which belongs to another
// package or to a variable; a word with an underscore, which is the
// specification's notation; a word beside a slash, which is a path; and
// the fenced blocks of the Markdown files and the indented code of the
// package comments. A compound word may be the plural of a name. The
// compound words that are not names of the API are listed in notationWords.
func TestDocumentsNameExistingAPI(t *testing.T) {
	packages := loadDocumentedPackages(t)
	tests := testFunctions(t)
	withConformance := conformanceInTree(t)
	usedNotation := map[string]bool{}

	checked := 0
	for _, document := range apiDocuments(t) {
		// The packages a document may name without a qualifier.
		visible := []string{"ake", "prekey", "record"}
		if strings.HasPrefix(document, "internal/reference/") {
			visible = append(visible, "reference")
		}
		inAny := func(found func(*types.Package) bool) bool {
			return slices.ContainsFunc(visible, func(qualifier string) bool { return found(packages[qualifier]) })
		}
		prose := documentProse(t, document)
		seen := map[string]bool{}
		for _, span := range dottedWord.FindAllStringIndex(prose, -1) {
			start, end := span[0], span[1]
			word := prose[start:end]
			if start > 0 && strings.ContainsRune("./-_0123456789", rune(prose[start-1])) {
				continue
			}
			if end < len(prose) && prose[end] == '/' {
				continue
			}
			parts := strings.Split(word, ".")
			if slices.Contains(fileSuffixes, parts[len(parts)-1]) {
				continue
			}
			if seen[word] {
				continue
			}
			seen[word] = true

			var missing string
			switch pkg, qualified := packages[parts[0]]; {
			case qualified && len(parts) > 1 && exported(parts[1]):
				checked++
				switch {
				case pkg.Scope().Lookup(parts[1]) == nil:
					missing = "package " + parts[0] + " has no " + parts[1]
				case len(parts) > 2 && exported(parts[2]) && !memberOf(pkg, parts[1], parts[2]):
					missing = parts[0] + "." + parts[1] + " has no field or method " + parts[2]
				}
			case !exported(parts[0]):
				// Another package's name, or a variable's member.
			case len(parts) > 1 && exported(parts[1]):
				checked++
				if notationWords[parts[0]] != "" {
					usedNotation[parts[0]] = true
					break
				}
				switch {
				case !inAny(func(pkg *types.Package) bool { return pkg.Scope().Lookup(parts[0]) != nil }):
					missing = "no package has " + parts[0]
				case !inAny(func(pkg *types.Package) bool { return memberOf(pkg, parts[0], parts[1]) }):
					missing = parts[0] + " has no field or method " + parts[1]
				}
			case testName.MatchString(parts[0]):
				checked++
				// A test of the conformance module is not in the tree when
				// the module is not: a name the document gives to the
				// module is then not looked for.
				if !tests[parts[0]] && (withConformance || !attributedToConformance(prose, start)) {
					missing = "no package under the tree has a function " + parts[0]
				}
			case compoundName.MatchString(parts[0]):
				checked++
				if notationWords[parts[0]] != "" {
					usedNotation[parts[0]] = true
					break
				}
				// A name may be written in the plural: BatchIDs.
				if !inAny(func(pkg *types.Package) bool {
					for _, name := range []string{parts[0], strings.TrimSuffix(parts[0], "s")} {
						if pkg.Scope().Lookup(name) != nil || memberOf(pkg, "", name) {
							return true
						}
					}
					return false
				}) {
					missing = "no package has " + parts[0] + ", and no exported type has it as a field or a method"
				}
			}
			if missing != "" {
				t.Errorf("%s writes %s: %s", document, word, missing)
			}
		}
	}
	if checked < 300 {
		t.Fatalf("only %d names of the API were found in the documents: the search does not read them", checked)
	}
	for word, what := range notationWords {
		if !usedNotation[word] {
			t.Errorf("notationWords lists %s (%s), and no document writes it", word, what)
		}
	}
}
