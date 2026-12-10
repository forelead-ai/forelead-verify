//go:build !(js && wasm)

package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"html"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// cspTemplate is the policy in page.html: no request and no outside resource of
// any kind, and only the page's own inline scripts and style (by hash) may run.
const cspTemplate = `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src {{SCRIPT_HASHES}} 'wasm-unsafe-eval'; style-src {{STYLE_HASHES}}; base-uri 'none'; form-action 'none'">`

// forbidden would put text from a file into the page as markup, run text as
// code, leave the page, or reach the network or an outside resource.
var forbidden = []string{"innerhtml", "outerhtml", "insertadjacenthtml", "document.write", "eval(", "new function", "settimeout(\"", "fetch(",
	"xmlhttprequest", "websocket", "eventsource", "sendbeacon", "import(", "importscripts", "src=", "href=", "action=", "url(", "@import",
	"<link", "<img", "<iframe", "<object", "<embed", "<base", "<a ", "location", "window.open(", `setattribute("on`, "setattribute('on", `http-equiv="refresh"`,
	"'unsafe-inline'", "'unsafe-eval'", "'unsafe-hashes'"}

func checkForbidden(t *testing.T, name, page string) {
	t.Helper()
	lower := strings.ToLower(page)
	for _, s := range forbidden {
		if strings.Contains(lower, s) {
			t.Errorf("%s holds %q", name, s)
		}
	}
}

func TestPageSource(t *testing.T) {
	if strings.Count(template, cspTemplate) != 1 || strings.Index(template, cspTemplate) > strings.Index(template, "<style") || strings.Count(template, "Content-Security-Policy") != 1 {
		t.Error("page.html: the content security policy is missing, changed, repeated or comes after the style")
	}
	checkForbidden(t, "page.html", template)
	// No inline handler or style attribute: the policy would refuse them, and
	// markup must not be how anything runs or looks.
	if m := regexp.MustCompile(`(?i)<[a-z][^>]*\s(on[a-z]+|style)\s*=`).FindString(template); m != "" {
		t.Errorf("page.html has an inline handler or style attribute: %s", m)
	}
	// The only address on the page is the example a person reads.
	for _, u := range regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://[^\s"'<>]*`).FindAllString(template, -1) {
		if u != "https://forelead.example" {
			t.Errorf("page.html names %s", u)
		}
	}
}

// An empty or all-spaces file name must still draw a box, or its row reads as
// if no file was given.
func TestNameBoxIsVisibleWhenEmpty(t *testing.T) {
	rule := regexp.MustCompile(`(?m)^\.name \{[^}]*\}`).FindString(template)
	for _, want := range []string{"min-width:", "min-height:", "border:", "overflow: hidden"} {
		if !strings.Contains(rule, want) {
			t.Errorf("page.html: the .name rule lacks %q: %s", want, rule)
		}
	}
}

func TestRender(t *testing.T) {
	goroot, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		t.Fatal(err)
	}
	wasmExec, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(goroot)), "lib", "wasm", "wasm_exec.js"))
	if err != nil {
		t.Fatal(err)
	}
	notices, err := os.ReadFile("../../../THIRD_PARTY_NOTICES")
	if err != nil {
		t.Fatal(err)
	}
	wasm := bytes.Repeat([]byte("\x00asm example checker "), 1000)
	page, gzipped, err := render(template, string(wasmExec), wasm, string(notices), `<b>&"`, "")
	if err != nil {
		t.Fatal(err)
	}
	s := string(page)

	// The notices are text in a <pre>, escaped; the forbidden list runs over the
	// rest (the notices use "location" once, as a word).
	escaped := html.EscapeString(string(notices))
	if strings.Count(s, "<pre>"+escaped+"</pre>") != 1 || strings.Contains(escaped, "<") {
		t.Fatal("the licence notices are not in the page once, as text")
	}
	checkForbidden(t, "the built page", strings.Replace(s, escaped, "", 1))

	// The policy names exactly the scripts that run and the style in this file.
	var scripts, styles []string
	for _, m := range regexp.MustCompile(`(?s)<script([^>]*)>(.*?)</script>`).FindAllStringSubmatch(s, -1) {
		switch m[1] {
		case ` type="application/octet-stream" id="checker"`:
		case "", ` id="logic"`, ` id="screen"`:
			scripts = append(scripts, sha256Source(m[2]))
		default:
			t.Fatalf("unexpected script element <script%s>", m[1])
		}
	}
	for _, m := range regexp.MustCompile(`(?s)<style[^>]*>(.*?)</style>`).FindAllStringSubmatch(s, -1) {
		styles = append(styles, sha256Source(m[1]))
	}
	if len(scripts) != 4 || len(styles) != 1 {
		t.Fatalf("%d scripts and %d styles", len(scripts), len(styles))
	}
	want := `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src ` + strings.Join(scripts, " ") + ` 'wasm-unsafe-eval'; style-src ` + styles[0] + `; base-uri 'none'; form-action 'none'">`
	if strings.Count(s, want) != 1 || strings.Count(s, "Content-Security-Policy") != 1 || strings.Index(s, want) > strings.Index(s, "<style") {
		t.Fatalf("the policy is not %s", want)
	}

	if strings.Contains(s, "{{") || !strings.Contains(s, "<code>&lt;b&gt;&amp;&#34;</code>") || !strings.Contains(s, string(wasmExec)) ||
		!strings.Contains(s, "{ maxExport: 134217728, maxSigners: 1048576 }") {
		t.Fatal("placeholders not filled as expected")
	}
	b64 := s[strings.Index(s, `id="checker">`)+len(`id="checker">`):]
	b64 = b64[:strings.Index(b64, "<")]
	packed, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(packed) != gzipped || gzipped >= len(wasm)/10 {
		t.Fatalf("checker: %v, %d bytes, reported %d", err, len(packed), gzipped)
	}
	r, err := gzip.NewReader(bytes.NewReader(packed))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(r); err != nil || !bytes.Equal(got, wasm) {
		t.Fatalf("checker does not unpack to the WebAssembly: %v", err)
	}
	if page, _, _ := render(template, string(wasmExec), wasm, "", "", ""); !strings.Contains(string(page), "<p>Built from Forelead platform commit <code>unknown</code>, as stated by whoever built this page. This page makes no network requests") || strings.Contains(string(page), "Apache") {
		t.Fatal("no commit given, but the footer does not say unknown")
	}
	// A release names its version in place of the commit, escaped like it.
	if page, _, _ := render(template, string(wasmExec), wasm, "", "c", `v1.0.0<b>`); !strings.Contains(string(page), "<p>Built from forelead-verify version <code>v1.0.0&lt;b&gt;</code>, as stated by whoever built this page. forelead-verify is Copyright 2026 Forelead, Inc., and is licensed under the Apache License 2.0. This page makes no network requests") || strings.Contains(string(page), "platform commit") {
		t.Fatal("a version given, but the footer does not name it, the copyright and the licence in place of the commit")
	}
	if _, _, err := render(template, "x</SCRIPT>", wasm, "", "c", ""); err == nil {
		t.Fatal("a script that would end its element early was embedded")
	}

	// A checkout with Windows line ends builds the same page: a browser reads CR LF
	// as LF, so hashes taken over CR LF would refuse every script.
	crlf := func(s string) string { return strings.ReplaceAll(s, "\n", "\r\n") }
	if again, _, err := render(crlf(template), crlf(string(wasmExec)), wasm, crlf(string(notices)), `<b>&"`, ""); err != nil || !bytes.Equal(again, page) {
		t.Fatalf("a CR LF template gives a different page: %v", err)
	}

	// The builder's own check of what it wrote.
	if err := checkPolicy(s); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		strings.Replace(s, "const ui = makePage(", "const ui  = makePage(", 1),            // a script changed after hashing
		strings.Replace(s, "<style>", "<style>b{}", 1),                                    // the style changed
		strings.Replace(s, "'wasm-unsafe-eval'", "'unsafe-inline' 'wasm-unsafe-eval'", 1), // loosened
		strings.Replace(s, "</body>", "<script>x()</script></body>", 1),                   // a script added
		strings.Replace(s, "; form-action 'none'", "", 1),                                 // a directive dropped
	} {
		if bad == s {
			t.Fatal("test edit did not apply")
		}
		if err := checkPolicy(bad); err == nil {
			t.Fatal("checkPolicy passed a page whose policy does not match it")
		}
	}
}

func TestWritePage(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "README.md")
	if err := os.WriteFile(victim, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	// An existing symlink is refused and its target left alone.
	if err := os.Symlink(victim, filepath.Join(dir, "audit-verify.html")); err != nil {
		t.Fatal(err)
	}
	if _, err := writePage(dir, []byte("page")); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("symlink: %v", err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep" {
		t.Fatal("wrote through the symlink")
	}
	// A directory in its place is refused too.
	other := t.TempDir()
	if err := os.Mkdir(filepath.Join(other, "audit-verify.html"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := writePage(other, []byte("page")); err == nil {
		t.Fatal("directory: no error")
	}
	// A regular file is replaced, and no temporary file is left.
	out := t.TempDir()
	for _, page := range []string{"first", "second"} {
		path, err := writePage(out, []byte(page))
		if err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(path)
		fi, _ := os.Lstat(path)
		if string(b) != page || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o644 {
			t.Fatalf("%s: %q %v", path, b, fi.Mode())
		}
	}
	if left, _ := os.ReadDir(out); len(left) != 1 {
		t.Fatalf("left behind: %v", left)
	}
}

// sha256Source is the CSP hash source of an element's text, worked out here
// rather than with hashes, so a fault there shows.
func sha256Source(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}

func TestOutputMustBeOutsideTheRepository(t *testing.T) {
	// build checks with outside before it compiles or writes anything; calling
	// build here would write into the repository if the check broke.
	root, err := moduleRoot()
	if err != nil {
		t.Fatal(err)
	}
	if abs, _ := filepath.Abs("../../.."); abs != root {
		t.Fatalf("module root %s, want %s", root, abs)
	}
	links := t.TempDir()
	link, sub := filepath.Join(links, "root"), filepath.Join(links, "internal")
	if err := os.Symlink(root, link); err != nil {
		t.Fatal(err)
	}
	// internal is there both where the verifier is made and where it is published.
	if err := os.Symlink(filepath.Join(root, "internal"), sub); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ dir, root string }{
		{".", root}, {root, root}, {filepath.Join(root, "new", "dir"), root},
		{filepath.Join(link, "out"), root},   // through a link to the repository
		{filepath.Join(sub, "a", "b"), root}, // through a link into it
		{"docs", link},                       // the repository named by another path
	} {
		if err := outside(c.dir, c.root); err == nil || !strings.Contains(err.Error(), "inside the repository") {
			t.Errorf("%s: %v", c.dir, err)
		}
	}
	for _, dir := range []string{t.TempDir(), filepath.Join(t.TempDir(), "new", "dir"), root + "-sibling"} {
		if err := outside(dir, root); err != nil {
			t.Errorf("%s: %v", dir, err)
		}
	}
}
