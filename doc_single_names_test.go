// SPDX-License-Identifier: Apache-2.0

package ake_test

import (
	"go/types"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
)

// proseWords are single capitalised words the documents write where a name
// of the API is read, and that are not one. Each is listed with what it
// is. The test fails for a word listed here that it does not meet in any
// document as such a name, so every entry of the list is one it uses.
var proseWords = map[string]string{
	"Go":        "the language",
	"Python":    "the language of the cross-check script",
	"Apache":    "the licence, in the line that states it",
	"Package":   "the word a package comment begins with, which follows the licence line",
	"Unix":      "Unix time",
	"Signal":    "the Signal protocol",
	"Byzantine": "a Byzantine fault",

	"Truncate": "record/doc.go: the method of time.Time",
	"Round":    "record/doc.go: the method of time.Time",
	"Delivery": "record/doc.go: the type of internal/reference, which package record does not hold",
	"Count":    "SPEC.md: the number an epoch opener carries",

	"Cryptographic": "doc.go: the Go Cryptographic Module, as its certificate names it",
	"Module":        "doc.go: the Go Cryptographic Module, as its certificate names it",

	// Words that begin a sentence of a package comment and that no
	// document writes in small letters.
	"Unmarshal":       "doc.go: the unmarshal methods as a kind",
	"Decoders":        "doc.go: prose",
	"Choosing":        "doc.go: prose",
	"Implementations": "doc.go and prekey/doc.go: prose",
	"Aborting":        "record/doc.go: prose",
	"Persisting":      "record/doc.go: prose",
	"Resuming":        "record/doc.go: prose",
}

// backtickedWord finds a single capitalised word alone in backticks, with
// or without the parentheses of a call.
var backtickedWord = regexp.MustCompile("`([A-Z][a-z]+)(?:\\(\\))?`")

// singleName matches a single capitalised word of letters.
var singleName = regexp.MustCompile(`^[A-Z][a-z]+$`)

// sentenceEnd and paragraphEnd divide prose.
var (
	sentenceEnd  = regexp.MustCompile(`[.?!]\s+`)
	paragraphEnd = regexp.MustCompile(`\n[ \t]*\n`)
)

// insideSentence reports whether the word that starts at start stands
// inside a sentence of prose: the text before it, on the same paragraph,
// ends in a small letter, a digit, a comma, a semicolon or a closing
// bracket. A word that begins a sentence, a paragraph, a heading or a list
// item does not.
func insideSentence(prose string, start int) bool {
	newlines := 0
	for i := start - 1; i >= 0; i-- {
		switch c := prose[i]; {
		case c == '\n':
			if newlines++; newlines > 1 {
				return false
			}
		case c == ' ' || c == '\t':
		default:
			return 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == ',' || c == ';' || c == ')'
		}
	}
	return false
}

// Every single capitalised word that a document writes as a name of the
// API is one. TestDocumentsNameExistingAPI reads the words whose shape
// alone says they are names; a single capitalised word, as Wake, Tick or
// Seal, is English as often, and is read here only where the document
// marks it as a name:
//
//   - in a Markdown file, a word alone in backticks, with or without the
//     parentheses of a call, in a sentence that also names an exported
//     type of the documented packages or one of the packages;
//   - in a package comment, which godoc renders without backticks and
//     which is about its package throughout, a word inside a sentence, so
//     that its capital is not the capital a sentence begins with;
//   - in a package comment, a word that begins a sentence, when no
//     document writes the same word in small letters anywhere, so that it
//     is not a word of the prose.
//
// A word that is read has to be an exported name of one of the packages
// the document may name, or a field or a method of one of their exported
// types; it may be the plural of one. The words that are read and are not
// names are listed in proseWords.
//
// What this does not read: a single capitalised word of a Markdown file
// outside backticks, or in a sentence that names no type and no package;
// and a word that begins a sentence of a package comment and is also a
// word of the prose, as Open or Close are. A name that exists and is the
// wrong one passes, here as in TestDocumentsNameExistingAPI.
func TestDocumentsNameExistingAPIBySingleWords(t *testing.T) {
	packages := loadDocumentedPackages(t)
	documents := apiDocuments(t)

	// Every word a document writes in small letters.
	small := map[string]bool{}
	prose := map[string]string{}
	for _, document := range documents {
		prose[document] = documentProse(t, document)
		for _, word := range regexp.MustCompile(`[A-Za-z]+`).FindAllString(prose[document], -1) {
			if word == strings.ToLower(word) {
				small[word] = true
			}
		}
	}

	usedProse := map[string]bool{}
	read := map[string]bool{}
	for _, document := range documents {
		visible := []string{"ake", "prekey", "record"}
		if strings.HasPrefix(document, "internal/reference/") {
			visible = append(visible, "reference")
		}
		inAny := func(found func(*types.Package) bool) bool {
			return slices.ContainsFunc(visible, func(qualifier string) bool { return found(packages[qualifier]) })
		}
		isType := func(name string) bool {
			return inAny(func(pkg *types.Package) bool {
				_, ok := pkg.Scope().Lookup(name).(*types.TypeName)
				return ok
			})
		}
		isName := func(word string) bool {
			return inAny(func(pkg *types.Package) bool {
				for _, name := range []string{word, strings.TrimSuffix(word, "s"), strings.TrimSuffix(word, "ies") + "y"} {
					if pkg.Scope().Lookup(name) != nil || memberOf(pkg, "", name) {
						return true
					}
				}
				return false
			})
		}
		check := func(word, how string) {
			if read[document+" "+word] {
				return
			}
			read[document+" "+word] = true
			switch {
			case isName(word):
			case proseWords[word] != "":
				usedProse[word] = true
			default:
				t.Errorf("%s writes %s %s: no package has it, and no exported type has it as a field or a method", document, word, how)
			}
		}

		if strings.HasSuffix(document, ".go") {
			text := prose[document]
			for _, span := range dottedWord.FindAllStringIndex(text, -1) {
				start, end := span[0], span[1]
				word := text[start:end]
				if !singleName.MatchString(word) {
					continue
				}
				if start > 0 && strings.ContainsRune("./-_0123456789", rune(text[start-1])) {
					continue
				}
				if end < len(text) && text[end] == '/' {
					continue
				}
				switch {
				case insideSentence(text, start):
					check(word, "inside a sentence")
				case !small[strings.ToLower(word)]:
					check(word, "at the start of a sentence, and no document writes "+strings.ToLower(word))
				}
			}
			continue
		}
		for _, paragraph := range paragraphEnd.Split(prose[document], -1) {
			for _, sentence := range sentenceEnd.Split(paragraph, -1) {
				words := backtickedWord.FindAllStringSubmatch(sentence, -1)
				if words == nil {
					continue
				}
				namesAPI := false
				for _, other := range dottedWord.FindAllString(sentence, -1) {
					for _, part := range strings.Split(other, ".") {
						if slices.Contains(visible, part) || exported(part) && isType(part) {
							namesAPI = true
						}
					}
				}
				if !namesAPI {
					continue
				}
				for _, word := range words {
					check(word[1], "in backticks, in a sentence that names a type or a package")
				}
			}
		}
	}

	names := make([]string, 0, len(read))
	for name := range read {
		names = append(names, name)
	}
	sort.Strings(names)
	t.Logf("%d single words are read as names: %s", len(names), strings.Join(names, ", "))
	if len(names) < 100 {
		t.Fatalf("only %d single words were read as names of the API: the search does not read them", len(names))
	}
	for word, what := range proseWords {
		if !usedProse[word] {
			t.Errorf("proseWords lists %s (%s), and no document writes it where a name is read", word, what)
		}
	}
}
