package main

import (
	"errors"
	"go/scanner"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The verifier is read by people outside the company that makes the files it
// checks. Its comments say why the code is as it is in words a stranger can
// follow, and nothing in it points at the maker's own issues, documents,
// decisions, code, machines or people.

// inComments are refused in any comment of the verifier.
var inComments = map[string]*regexp.Regexp{
	"an issue or pull request number":        regexp.MustCompile(`#[0-9]`),
	"a numbered issue, pull request or card": regexp.MustCompile(`(?i)\b(issue|pull request|PR|card)s? #?[0-9]{2,}`),
	"a package of the product":               regexp.MustCompile(`\binternal/[a-z]+`),
	"a document of the product":              regexp.MustCompile(`\bdocs/[\w-]+\.md\b`),
	"a numbered decision or design record":   regexp.MustCompile(`(?i)\b(decision|design record)s? [0-9]`),
	labelHint:                                regexp.MustCompile(`\b[A-Z][0-9]{1,2}\b`),
	"a name for a part of the product only":  regexp.MustCompile(`(?i)\bcontrol\s+plane\b`),
}

// labelHint names the one pattern that also trips on plain prose now and then;
// a false alarm costs a rewording, a leaked label does not come back.
const labelHint = "a label from a review or a work item (a word such as A1 in plain prose trips this too: reword it, for example \"the first case\")"

// inStrings are refused in any Go string literal of the verifier. A numbered
// HTML character reference (an ampersand, then the number) is not one.
var inStrings = map[string]*regexp.Regexp{
	"an issue or pull request number": regexp.MustCompile(`(?:^|[^&])#[0-9]{2,}`),
}

// ownPackages are the only packages under internal/ a comment may name.
var ownPackages = map[string]bool{"internal/auditexport": true, "internal/sigverify": true}

// inText are refused anywhere in the verifier: code, test data and comments.
var inText = map[string]*regexp.Regexp{
	"an e-mail address":                     regexp.MustCompile(`[\w.+-]+@[\w-]+(\.[\w-]+)*\.[A-Za-z]{2,}\b`),
	"one of the maker's own host names":     regexp.MustCompile(`(?i)\bforelead\.(app|ai)\b`),
	"a private network name":                regexp.MustCompile(`(?i)\.(internal|lan|corp|home\.arpa|ts\.net)\b`),
	"a local service address":               regexp.MustCompile(`(?i)\blocalhost:[0-9]`),
	ipAddress:                               regexp.MustCompile(`\b[0-9]+(\.[0-9]+){3,}\b`),
	"an ID in the form real workspaces use": regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`),
}

// ipAddress matches every run of dotted numbers; ipLike keeps the ones that
// can be an address. A first number of 0, 1 or 2 is left out: certificate
// object identifiers start there (2.5.29.15 is key usage), and so do no
// private or internal networks.
const ipAddress = "an IP address"

func ipLike(m string) bool {
	parts := strings.Split(m, ".")
	if len(parts) != 4 {
		return false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n > 255 || i == 0 && n < 3 {
			return false
		}
	}
	return true
}

// otherComments finds comments in the page and the Node scripts.
var otherComments = regexp.MustCompile(`//[^\n]*|/\*[\s\S]*?\*/|<!--[\s\S]*?-->`)

// comments returns the comments of one file of the verifier and, for Go, its
// string literals.
func comments(t *testing.T, path string, src []byte) (list, strs []string) {
	if !strings.HasSuffix(path, ".go") {
		return otherComments.FindAllString(string(src), -1), nil
	}
	fset := token.NewFileSet()
	var s scanner.Scanner
	s.Init(fset.AddFile(path, -1, len(src)), src, func(pos token.Position, msg string) { t.Errorf("%s: %s", pos, msg) }, scanner.ScanComments)
	for {
		_, tok, lit := s.Scan()
		switch tok {
		case token.EOF:
			return list, strs
		case token.COMMENT:
			list = append(list, lit)
		case token.STRING:
			strs = append(strs, lit)
		}
	}
}

func TestNoInternalReferences(t *testing.T) {
	files := 0
	for _, dir := range append([]string{"."}, published[2:]...) {
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			src, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			files++
			for what, re := range inText {
				for _, m := range re.FindAllString(string(src), -1) {
					if what != ipAddress || ipLike(m) {
						t.Errorf("%s: %s: %q", path, what, m)
					}
				}
			}
			list, strs := comments(t, path, src)
			for _, c := range strs {
				for what, re := range inStrings {
					for _, m := range re.FindAllString(c, -1) {
						t.Errorf("%s: a string holds %s: %q", path, what, m)
					}
				}
			}
			for _, c := range list {
				for what, re := range inComments {
					for _, m := range re.FindAllString(c, -1) {
						if !ownPackages[m] {
							t.Errorf("%s: a comment holds %s: %q", path, what, m)
						}
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if files < 20 {
		t.Fatalf("only %d files read: the walk missed the verifier", files)
	}
	// What is published beside the code: the worked example is data, like the
	// test data above; the rest is prose, and is read whole as a comment is.
	prose, examples := kitFiles(t)
	for _, path := range append(prose, examples...) {
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for what, re := range inText {
			for _, m := range re.FindAllString(string(src), -1) {
				if what != ipAddress || ipLike(m) {
					t.Errorf("%s: %s: %q", path, what, m)
				}
			}
		}
		if slices.Contains(examples, path) {
			continue
		}
		for what, re := range inComments {
			for _, m := range re.FindAllString(string(src), -1) {
				if !ownPackages[m] {
					t.Errorf("%s: %s: %q", path, what, m)
				}
			}
		}
	}
}

// kitFiles are the files published at the root of the verifier's own tree,
// beside its packages: the line-end rule for git, the licence, the notice, the
// plain-words page, the release script, and the worked example the tree ships.
// Where the verifier is made, the first five sit in the kit's directory beside
// this one, and the worked example is only generated.
func kitFiles(t *testing.T) (prose, examples []string) {
	dir := "../verify-kit"
	if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
		dir = "../.."
	} else if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{".gitattributes", "LICENSE", "NOTICE", "README.md", "release.sh"} {
		prose = append(prose, filepath.Join(dir, name))
	}
	examples, err := filepath.Glob(filepath.Join(dir, "examples", "*"))
	if err != nil {
		t.Fatal(err)
	}
	return prose, examples
}
