//go:build !(js && wasm)

// Command page builds audit-verify.html, a single file that checks an audit
// export in the browser with no network:
//
//	go run ./cmd/forelead-verify/page -o DIR [-commit ID | -version VERSION]
//
// It compiles this same package for GOOS=js GOARCH=wasm (wasm.go), gzips it and
// embeds it with Go's own wasm_exec.js and the repository's THIRD_PARTY_NOTICES
// in page.html. Nothing is written but DIR/audit-verify.html, and DIR must be
// outside the repository.
package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"html"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/forelead-ai/forelead-verify/internal/auditexport"
)

//go:embed page.html
var template string

const pkg = "github.com/forelead-ai/forelead-verify/cmd/forelead-verify/page"

func main() {
	out := flag.String("o", "", "directory outside the repository to write audit-verify.html into (required)")
	commit := flag.String("commit", "", `platform commit the page is built from, shown in its footer ("unknown" when empty)`)
	version := flag.String("version", "", "release version of forelead-verify the page is built for, shown in its footer in place of a commit")
	flag.Parse()
	if *out == "" || flag.NArg() != 0 || *commit != "" && *version != "" {
		fmt.Fprintln(os.Stderr, "usage: go run ./cmd/forelead-verify/page -o DIR [-commit ID | -version VERSION]")
		os.Exit(2)
	}
	if err := build(*out, *commit, *version); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func build(dir, commit, version string) error {
	root, err := moduleRoot()
	if err != nil {
		return err
	}
	if err := outside(dir, root); err != nil {
		return err
	}
	notices, err := os.ReadFile(filepath.Join(root, "THIRD_PARTY_NOTICES"))
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp("", "audit-verify-page-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	wasm := filepath.Join(tmp, "checker.wasm")
	cmd := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-ldflags=-s -w -buildid=", "-o", wasm, pkg)
	cmd.Env, cmd.Stdout, cmd.Stderr = append(os.Environ(), "GOOS=js", "GOARCH=wasm", "CGO_ENABLED=0"), os.Stderr, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("building the checker: %w", err)
	}
	goroot, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		return fmt.Errorf("go env GOROOT: %w", err)
	}
	wasmExec, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(goroot)), "lib", "wasm", "wasm_exec.js"))
	if err != nil {
		return err
	}
	code, err := os.ReadFile(wasm)
	if err != nil {
		return err
	}
	page, gzipped, err := render(template, string(wasmExec), code, string(notices), commit, version)
	if err != nil {
		return err
	}
	path, err := writePage(dir, page)
	if err != nil {
		return err
	}
	// Read the file back: report success only for a page whose policy admits
	// exactly the scripts and style it holds.
	written, err := os.ReadFile(path)
	if err == nil && !bytes.Equal(written, page) {
		err = errors.New("the file on disk is not the page that was written")
	}
	if err == nil {
		err = checkPolicy(string(written))
	}
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	fmt.Printf("%s: %d bytes, sha256 %x (checker %d bytes, %d gzipped)\n", path, len(page), sha256.Sum256(page), len(code), gzipped)
	return nil
}

// writePage writes DIR/audit-verify.html through a temporary file renamed over
// it, so an existing symlink is replaced, never followed; anything there that
// is not a regular file is refused.
func writePage(dir string, page []byte) (string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	path := filepath.Join(dir, "audit-verify.html")
	if fi, err := os.Lstat(path); err == nil && !fi.Mode().IsRegular() {
		return "", fmt.Errorf("refusing to replace %s: it is not a regular file", path)
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	f, err := os.CreateTemp(dir, ".audit-verify-*.html")
	if err != nil {
		return "", err
	}
	defer os.Remove(f.Name()) // already renamed on success
	_, err = f.Write(page)
	if err == nil {
		err = f.Chmod(0o644)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	return path, err
}

func moduleRoot() (string, error) {
	gomod, err := exec.Command("go", "env", "GOMOD").Output()
	if err != nil {
		return "", fmt.Errorf("go env GOMOD: %w", err)
	}
	if filepath.Base(strings.TrimSpace(string(gomod))) != "go.mod" {
		return "", errors.New("run this inside the platform repository")
	}
	return filepath.Dir(strings.TrimSpace(string(gomod))), nil
}

// outside refuses an output directory inside the repository. The part of the
// path that exists is resolved, then each directory up from it is compared with
// the repository by file identity, so symlinks and a differently-cased spelling
// (macOS, Windows) are caught too.
func outside(dir, root string) error {
	rootInfo, err := os.Stat(root)
	if err != nil {
		return err
	}
	p, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	for q, rest := p, ""; ; {
		if r, err := filepath.EvalSymlinks(q); err == nil {
			p = filepath.Join(r, rest)
			break
		}
		parent := filepath.Dir(q)
		if parent == q {
			break
		}
		q, rest = parent, filepath.Join(filepath.Base(q), rest)
	}
	for {
		if fi, err := os.Stat(p); err == nil && os.SameFile(fi, rootInfo) {
			return fmt.Errorf("refusing to write into %s: it is inside the repository, and the page is a build output", dir)
		}
		parent := filepath.Dir(p)
		if parent == p {
			return nil
		}
		p = parent
	}
}

var (
	scriptRE = regexp.MustCompile(`(?s)<script([^>]*)>(.*?)</script>`)
	styleRE  = regexp.MustCompile(`(?s)<style>(.*?)</style>`)
)

// hashes lists the CSP source of every inline script that runs (a script with a
// type attribute is the data block) and of every style element in page.
func hashes(page string) (scripts, styles []string) {
	h := func(s string) string {
		sum := sha256.Sum256([]byte(s))
		return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
	}
	for _, m := range scriptRE.FindAllStringSubmatch(page, -1) {
		if !strings.Contains(m[1], "type=") {
			scripts = append(scripts, h(m[2]))
		}
	}
	for _, m := range styleRE.FindAllStringSubmatch(page, -1) {
		styles = append(styles, h(m[1]))
	}
	return scripts, styles
}

// checkPolicy checks that the page's content security policy lists exactly the
// hashes of the scripts and style the page holds, and nothing unsafe.
func checkPolicy(page string) error {
	m := policyRE.FindAllStringSubmatch(page, -1)
	if len(m) != 1 {
		return errors.New("the page must hold one content security policy")
	}
	got := map[string]string{}
	for _, d := range strings.Split(m[0][1], ";") {
		name, sources, _ := strings.Cut(strings.TrimSpace(d), " ")
		got[name] = sources
	}
	scripts, styles := hashes(page)
	want := map[string]string{
		"default-src": "'none'", "script-src": strings.Join(append(scripts, "'wasm-unsafe-eval'"), " "),
		"style-src": strings.Join(styles, " "), "base-uri": "'none'", "form-action": "'none'",
	}
	if len(got) != len(want) {
		return fmt.Errorf("the content security policy is %q", m[0][1])
	}
	for k, v := range want {
		if got[k] != v {
			return fmt.Errorf("the content security policy has %s %q, want %q", k, got[k], v)
		}
	}
	return nil
}

var policyRE = regexp.MustCompile(`<meta http-equiv="Content-Security-Policy" content="([^"]*)">`)

// render fills tmpl (page.html). Each placeholder must appear exactly once. Line
// ends become LF first, as a browser reads them, so the hashes in the content
// security policy, filled last, match what the browser hashes. The footer names
// the release version, with the tool's copyright and licence, when there is
// one, and the commit otherwise.
func render(tmpl, wasmExec string, wasm []byte, notices, commit, version string) (page []byte, gzipped int, err error) {
	lf := strings.NewReplacer("\r\n", "\n", "\r", "\n")
	tmpl, wasmExec, notices = lf.Replace(tmpl), lf.Replace(wasmExec), lf.Replace(notices)
	if strings.Contains(strings.ToLower(wasmExec), "</script") || strings.Contains(wasmExec, "<!--") {
		return nil, 0, errors.New("wasm_exec.js would end its script element early")
	}
	var gz bytes.Buffer
	w, _ := gzip.NewWriterLevel(&gz, gzip.BestCompression)
	if _, err := w.Write(wasm); err != nil {
		return nil, 0, err
	}
	if err := w.Close(); err != nil {
		return nil, 0, err
	}
	if commit == "" {
		commit = "unknown"
	}
	builtFrom := "Built from Forelead platform commit <code>" + html.EscapeString(commit) + "</code>, as stated by whoever built this page."
	if version != "" {
		builtFrom = "Built from forelead-verify version <code>" + html.EscapeString(version) + "</code>, as stated by whoever built this page. " +
			"forelead-verify is Copyright 2026 Forelead, Inc., and is licensed under the Apache License 2.0."
	}
	pairs := []string{
		"{{BUILT_FROM}}", builtFrom,
		"{{MAX_EXPORT}}", strconv.Itoa(auditexport.MaxExport),
		"{{MAX_SIGNERS}}", strconv.Itoa(auditexport.MaxSigners),
		"/*WASM_EXEC*/", wasmExec, // a comment in the template, so the template itself is a script that does nothing
		"{{CHECKER}}", base64.StdEncoding.EncodeToString(gz.Bytes()),
		"{{NOTICES}}", html.EscapeString(notices),
	}
	for i := 0; i < len(pairs); i += 2 {
		if strings.Count(tmpl, pairs[i]) != 1 {
			return nil, 0, fmt.Errorf("page.html must hold %s exactly once", pairs[i])
		}
	}
	s := strings.NewReplacer(pairs...).Replace(tmpl)
	scripts, styles := hashes(s)
	for _, p := range []string{"{{SCRIPT_HASHES}}", "{{STYLE_HASHES}}"} {
		if strings.Count(s, p) != 1 {
			return nil, 0, fmt.Errorf("the filled page must hold %s exactly once", p)
		}
	}
	s = strings.NewReplacer("{{SCRIPT_HASHES}}", strings.Join(scripts, " "), "{{STYLE_HASHES}}", strings.Join(styles, " ")).Replace(s)
	return []byte(s), gz.Len(), nil
}
