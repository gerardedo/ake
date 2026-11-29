// SPDX-License-Identifier: Apache-2.0

package ake_test

import (
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"regexp"
	"strings"
	"testing"
)

// readmeGoBlock is one fenced Go code block of the README and the heading
// of the section it stands in.
type readmeGoBlock struct {
	heading string
	code    string
}

// readmeGoBlocks returns every fenced Go code block of the README, in
// order.
func readmeGoBlocks(t *testing.T) []readmeGoBlock {
	t.Helper()
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	var blocks []readmeGoBlock
	heading := ""
	var open *readmeGoBlock
	for _, line := range strings.SplitAfter(string(readme), "\n") {
		text := strings.TrimRight(line, "\r\n")
		switch {
		case open != nil && strings.HasPrefix(text, "```"):
			blocks = append(blocks, *open)
			open = nil
		case open != nil:
			open.code += line
		case text == "```go":
			open = &readmeGoBlock{heading: heading}
		case strings.HasPrefix(text, "## "):
			heading = text
		}
	}
	if open != nil {
		t.Fatalf("the Go code block under %q is not closed", open.heading)
	}
	return blocks
}

// readmeGoWrappers says how each Go code block of the README compiles: the
// text that goes before it, for the blocks of one section in their order.
// The README currently sends readers to complete runnable examples instead
// of showing a cryptographic flow that discards errors, so it has no Go block.
var readmeGoWrappers = map[string][]string{}

// Every Go code sample of the README compiles: every name it uses is
// declared, every method it calls exists, and nothing is left unused. A
// sample that is added without saying here how it compiles fails.
func TestReadmeGoSnippetsCompile(t *testing.T) {
	blocks := readmeGoBlocks(t)
	seen := map[string]int{}
	for _, block := range blocks {
		index := seen[block.heading]
		seen[block.heading]++
		wrappers := readmeGoWrappers[block.heading]
		if index >= len(wrappers) {
			t.Errorf("Go code block %d under %q is not compiled: add what goes before it to readmeGoWrappers", index+1, block.heading)
			continue
		}
		source := wrappers[index] + block.code + "}\n"
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, "readme_snippet.go", source, parser.SkipObjectResolution)
		if err != nil {
			t.Errorf("Go code block %d under %q does not parse: %v", index+1, block.heading, err)
			continue
		}
		config := types.Config{Importer: importer.ForCompiler(fset, "source", nil)}
		if _, err := config.Check("snippet", fset, []*ast.File{file}, nil); err != nil {
			t.Errorf("Go code block %d under %q does not compile: %v", index+1, block.heading, err)
		}
	}
	for heading, wrappers := range readmeGoWrappers {
		if seen[heading] != len(wrappers) {
			t.Errorf("README.md has %d Go code blocks under %q, readmeGoWrappers describes %d", seen[heading], heading, len(wrappers))
		}
	}
}

// readmeAPIName matches text in backticks that is written like a name of
// the Go API: an exported identifier, optionally behind one of the three
// package names, optionally followed by an exported member, optionally
// followed by the parentheses of a call.
var readmeAPIName = regexp.MustCompile(`^(?:(ake|prekey|record)\.)?([A-Z][A-Za-z0-9]*)(?:\.([A-Z][A-Za-z0-9]*))?(\(\))?$`)

// readmeToolchainSettings are the names the README puts in backticks that
// are written like a name of the Go API and are settings of the Go
// toolchain instead: environment variables a build or a process reads.
var readmeToolchainSettings = map[string]bool{"GOFIPS140": true, "GODEBUG": true}

// lookupMember finds an exported field or method of any exported type of
// pkg, or of the one named typeName when that is not empty.
func lookupMember(pkg *types.Package, typeName, member string) types.Object {
	scope := pkg.Scope()
	for _, name := range scope.Names() {
		object, isType := scope.Lookup(name).(*types.TypeName)
		if !isType || !object.Exported() || (typeName != "" && name != typeName) {
			continue
		}
		if found, _, _ := types.LookupFieldOrMethod(object.Type(), true, pkg, member); found != nil {
			return found
		}
	}
	return nil
}

// Every name of the Go API that the README's prose puts in backticks
// exists in one of the three packages: a function, type, variable or
// constant of the package, or a field or method of one of its types, and
// where the README writes a type before it, of that type. A name written
// with the parentheses of a call is a function or a method. The settings of
// the Go toolchain in readmeToolchainSettings are not names of the API and
// are not looked for.
func TestReadmeNamesExistingAPI(t *testing.T) {
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	source := importer.ForCompiler(fset, "source", nil)
	packages := map[string]*types.Package{}
	for name, path := range map[string]string{"ake": "edo.dev/ake", "prekey": "edo.dev/ake/prekey", "record": "edo.dev/ake/record"} {
		pkg, err := source.Import(path)
		if err != nil {
			t.Fatalf("loading %s: %v", path, err)
		}
		packages[name] = pkg
	}

	// Fenced blocks are compiled or are not Go; the prose is what is left.
	prose := regexp.MustCompile("(?s)```.*?```").ReplaceAllString(string(readme), "")
	checked := 0
	seen := map[string]bool{}
	for _, span := range regexp.MustCompile("`([^`\n]+)`").FindAllStringSubmatch(prose, -1) {
		written := span[1]
		match := readmeAPIName.FindStringSubmatch(written)
		if match == nil || seen[written] || readmeToolchainSettings[written] {
			continue
		}
		seen[written] = true
		checked++
		qualifier, name, member, call := match[1], match[2], match[3], match[4] != ""
		var found types.Object
		for packageName, pkg := range packages {
			if qualifier != "" && qualifier != packageName {
				continue
			}
			switch {
			case member != "":
				found = lookupMember(pkg, name, member)
			case pkg.Scope().Lookup(name) != nil:
				found = pkg.Scope().Lookup(name)
			case qualifier == "":
				found = lookupMember(pkg, "", name)
			}
			if found != nil {
				break
			}
		}
		if found == nil {
			t.Errorf("README.md names `%s`, which is not in the API of ake, prekey or record", written)
			continue
		}
		if _, isFunc := found.(*types.Func); call && !isFunc {
			t.Errorf("README.md writes `%s` as a call, and it is not a function or a method", written)
		}
	}
	if checked < 10 {
		t.Fatalf("only %d names of the API were found in the README's backticks: the pattern does not read it", checked)
	}
}
