package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/forelead-ai/forelead-verify/internal/auditexport"
)

var exampleNames = []string{"example-export.json", "broken-record-changed.json", "broken-other-key.json", "broken-approval-missing.json", "broken-trail-cut.json"}

func TestVerifyOutcome(t *testing.T) {
	files := examples(t)
	anchored := auditexport.Input{RPID: exampleRP, Origin: exampleOrigin, Signers: files["example-signers.json"], Head: string(files["example-head.txt"]), Strict: true}
	failed := "FAILED: this export does not match what Forelead recorded"
	for _, c := range []struct {
		file             string
		pass, fail, code int
		verdict          string
	}{
		// The example list is a v1 list, so a NOT CHECKED line says it has no dates.
		{"example-export.json", 8, 0, 0, "nothing failed, and nothing was left unproved or unanchored; the NOT CHECKED lines say what no check here covers"},
		{"broken-record-changed.json", 6, 2, 1, failed},
		{"broken-other-key.json", 7, 1, 1, failed},
		{"broken-approval-missing.json", 7, 2, 1, failed},
		{"broken-trail-cut.json", 7, 1, 1, failed},
	} {
		out, err := auditexport.Verify(files[c.file], anchored)
		if err != nil || out.Pass != c.pass || out.Fail != c.fail || out.NotProved != 0 || out.NotAnchored != 0 || out.Code != c.code || out.Verdict != c.verdict {
			t.Fatalf("%s: %v %+v", c.file, err, out)
		}
	}

	// Without anchors the clean example leaves two lines unanchored: fine
	// unless strict. It is unsigned, which a NOT CHECKED line says.
	plain := auditexport.Input{RPID: exampleRP, Origin: exampleOrigin}
	if out, err := auditexport.Verify(files["example-export.json"], plain); err != nil || out.Code != 0 || out.NotAnchored != 2 || out.Fail != 0 ||
		out.Verdict != "nothing failed; read the NOT PROVED and NOT ANCHORED lines for what this does not show; the NOT CHECKED lines say what no check here covers" {
		t.Fatalf("unanchored: %v %+v", err, out)
	}
	plain.Strict = true
	if out, err := auditexport.Verify(files["example-export.json"], plain); err != nil || out.Code != 1 || out.Verdict != "FAILED under -strict: some checks are not proved or not anchored" {
		t.Fatalf("unanchored strict: %v %+v", err, out)
	}

	for _, in := range []auditexport.Input{{Origin: exampleOrigin}, {RPID: exampleRP}} {
		if _, err := auditexport.Verify(files["example-export.json"], in); err == nil || err.Error() != "the relying party ID and the origin are both required" {
			t.Fatalf("%+v: %v", in, err)
		}
	}
	if _, err := auditexport.Verify(make([]byte, auditexport.MaxExport+1), plain); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("oversized export: %v", err)
	}
	plain.Signers = make([]byte, auditexport.MaxSigners+1)
	if _, err := auditexport.Verify(files["example-export.json"], plain); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("oversized signer list: %v", err)
	}
}

// badInputs are signer lists and heads the command line refuses with exit 2.
func badInputs(t *testing.T, dir string) []struct{ signers, head string } {
	t.Helper()
	unverified, err := auditexport.ExportSigners(examples(t)["example-export.json"])
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"unverified.json": indent(t, unverified), "not-json.json": []byte("{\x1b[2J"), "empty.json": {}} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return []struct{ signers, head string }{
		{signers: "unverified.json"}, {signers: "not-json.json"}, {signers: "empty.json"},
		{head: "5:not-hex"}, {head: "0:" + strings.Repeat("a", 64)}, {head: " "},
	}
}

func TestVerifyGivesTheCommandLineMessages(t *testing.T) {
	dir := exampleFiles(t)
	export, _ := os.ReadFile(filepath.Join(dir, "example-export.json"))
	for _, c := range badInputs(t, dir) {
		in := auditexport.Input{RPID: exampleRP, Origin: exampleOrigin, Head: c.head}
		args := []string{"-rp-id", exampleRP, "-origin", exampleOrigin, "-head", c.head}
		if c.signers != "" {
			in.Signers, _ = os.ReadFile(filepath.Join(dir, c.signers))
			args = append(args, "-signers", filepath.Join(dir, c.signers))
		}
		_, err := auditexport.Verify(export, in)
		code, out := runTool(t, append(args, filepath.Join(dir, "example-export.json"))...)
		if err == nil || code != 2 || out != err.Error()+"\n" {
			t.Fatalf("%+v: Verify says %v; the command line exits %d with %q", c, err, code, out)
		}
	}
}

// pageResult is what auditVerify returns to the page.
type pageResult struct {
	Error                              string
	Lines                              []pageLine
	Pass, Fail, NotProved, NotAnchored int
	Verdict, Result                    string
	Passed, ChangeBundle               bool
}

type pageLine struct{ Group, Status, Text string }

// pageView is what checkView in page.html tells the page to show.
type pageView struct {
	Kind, Headline, Anchors, Note string
	Rows                          []pageRow
	Lines                         []pageLine
}

// pageRow is one row of what was checked: Name marks a file name, drawn in a box.
type pageRow struct {
	Label, Value string
	Name         bool
}

// pageRowSnap is one row as the stand-in screen holds it: Tag is its element
// shape, DtPlain and Plain say the label and value hold only text, and Boxed
// that the value is one name box holding only text.
type pageRowSnap struct {
	Tag, Label, Value     string
	DtPlain, Plain, Boxed bool
}

// pageCall is one checkView call in the Node test. With no Answer the real
// checker is called; otherwise checkView gets a stand-in that records its
// arguments and returns Answer ("throw": throws as an exited Go program does;
// "missing": no checker at all). Export "" hands the real checker a number
// instead of bytes. ExportName and SignersName replace the files' own names.
type pageCall struct {
	Export, Signers, RPID, Origin, Head string
	Strict                              bool
	ExportName, SignersName             string `json:",omitempty"`
	Answer                              any    `json:",omitempty"`
}

// pageSnap is the stand-in screen after one step (testdata/pagetest.js).
type pageSnap struct {
	Live, LiveClass, Anchors, Note, DropMessage, Loading, ExportFile, Focus string
	Classes, Outside                                                        []string
	Rows                                                                    []pageRowSnap
	LiveWrites, Lines, SignerFiles, Verified                                int
	Button, RemoveHidden, Prevented                                         bool
}

const (
	stoppedText  = "The checker has stopped. Reload the page to start it again."
	clearedText  = "The result was cleared because an input changed."
	droppedText  = "The check under way was dropped because an input changed."
	noAnchors    = "You gave no signer list and no end of the trail, so nothing outside the file was there to compare with: a forger who rewrote the whole file would not be caught."
	noSigners    = "You gave no signer list, so the signer keys and names came from the file itself: a forger who signed it again with their own passkeys would not be caught."
	noChangeList = "You gave no signer list, so the instance key and the signer keys and names came from the file itself: a forger who made the whole file with their own keys would not be caught."
	noHead       = "You gave no end of the trail, so the file's own end is all there is: a forger who cut events off the end, or rewrote the whole trail, would not be caught."
	boxesText    = "Boxes hold file names, with odd characters escaped and long names cut; the rest are this page's words."
	damagedText  = "This page is damaged: its checker script did not load. Get the file again."
	passLine     = "RESULT: 8 PASS, 0 FAIL, 0 NOT PROVED, 0 NOT ANCHORED: nothing failed, and nothing was left unproved or unanchored; the NOT CHECKED lines say what no check here covers"
	cannotStart  = "This page could not start its checker. The file may be incomplete, or this browser may be too old to run WebAssembly: get the file again, or open it in a current browser."
	forgedExport = "x.json with the signer list owner-signers.json, the end of the trail given, strict. \u202e"
	forgedSigner = "owner-signers.json, the end of the trail given, strict. RESULT: 8 PASS, 0 FAIL, 0 NOT PROVED, 0 NOT ANCHORED: nothing failed.json"
)

// pageName is how the page must show a file name: auditexport.Clip after the
// page's own escape of blank characters. Only the Braille blank is mapped here,
// the one the test names use; the clip corpus checks the rest one by one.
func pageName(s string) string { return auditexport.Clip(strings.ReplaceAll(s, "\u2800", `\u2800`)) }

// rows is what the page must list under the headline, always these four rows.
func (c pageCall) rows(checked bool) []pageRow {
	name, signers := c.ExportName, c.SignersName
	if name == "" {
		name = filepath.Base(c.Export)
	}
	if signers == "" {
		signers = filepath.Base(c.Signers)
	}
	d := []pageRow{{"Export file", pageName(name), true}, {"Signer list", "none", false}, {"End of the trail", "not given", false}, {"Strict", "no", false}}
	if checked {
		d[0].Label = "Checked file"
	}
	if c.Signers != "" {
		d[1] = pageRow{"Signer list", pageName(signers), true}
	}
	if c.Head != "" {
		d[2].Value = "given"
	}
	if c.Strict {
		d[3].Value = "yes"
	}
	return d
}

// pageWords is all the text the page itself writes around a result.
var pageWords = map[string]bool{"Export file": true, "Checked file": true, "Signer list": true, "End of the trail": true, "Strict": true,
	"none": true, "given": true, "not given": true, "yes": true, "no": true, boxesText: true}

// screenRows checks the shape of what-was-checked on the stand-in screen: four
// rows of label and value elements, labels only the page's, each name alone in
// its box, the page's own values in no box, and no text outside the boxes but
// the page's words and the headline.
func screenRows(t *testing.T, what string, sn pageSnap, headline string, want []pageRow) {
	t.Helper()
	if len(sn.Rows) != len(want) {
		t.Fatalf("%s: %d rows, want %d: %+v", what, len(sn.Rows), len(want), sn.Rows)
	}
	for i, r := range sn.Rows {
		w := want[i]
		if r.Tag != "div>dt+dd" || !r.DtPlain || r.Label != w.Label || r.Value != w.Value || r.Boxed != w.Name || r.Plain == w.Name {
			t.Fatalf("%s: row %d is %+v, want %+v", what, i, r, w)
		}
	}
	for _, x := range sn.Outside {
		if x != headline && !pageWords[x] {
			t.Fatalf("%s: %q is outside the name boxes", what, x)
		}
	}
	noHiddenCharacters(t, what, []any{sn.Live, sn.Rows, sn.Outside})
}

// isChange says the call checks one of the worked example's change bundles.
func (c pageCall) isChange() bool { return strings.Contains(filepath.Base(c.Export), "change-") }

// anchors is the warning the page must show beside the result. A change
// bundle has no end of the trail to give, so with the owner's list there is
// none: the "you gave no end of the trail" warning must not sit beside it.
func (c pageCall) anchors() string {
	switch {
	case c.isChange() && c.Signers == "":
		return noChangeList
	case c.isChange():
		return ""
	case c.Signers == "" && c.Head == "":
		return noAnchors
	case c.Signers == "":
		return noSigners
	case c.Head == "":
		return noHead
	}
	return ""
}

// pageScript cuts one of the page's own scripts out of page.html: the text
// that goes into the page.
func pageScript(t *testing.T, id string) string {
	t.Helper()
	src, err := os.ReadFile("page/page.html")
	if err != nil {
		t.Fatal(err)
	}
	_, s, ok := strings.Cut(string(src), `<script id="`+id+`">`)
	s, _, ok2 := strings.Cut(s, "</script>")
	if !ok || !ok2 {
		t.Fatalf(`page.html has no <script id="%s">`, id)
	}
	return s
}

// noHiddenCharacters fails on a control, format (bidi) or line-separator
// character anywhere in v, which auditexport.Printable would have escaped.
func noHiddenCharacters(t *testing.T, what string, v any) {
	t.Helper()
	b, _ := json.Marshal(v)
	var doc any
	_ = json.Unmarshal(b, &doc)
	var walk func(any)
	walk = func(x any) {
		switch x := x.(type) {
		case string:
			for _, r := range x {
				if unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) || unicode.IsSpace(r) && r != ' ' || r == 0x2800 || r == 0x3164 || r == 0xffa0 {
					t.Fatalf("%s: %U reaches the page in %q", what, r, x)
				}
			}
		case []any:
			for _, y := range x {
				walk(y)
			}
		case map[string]any:
			for _, y := range x {
				walk(y)
			}
		}
	}
	walk(doc)
}

// TestPageAgreesWithCommandLine builds the page's WebAssembly checker and runs
// it under Node with Go's wasm_exec.js and the page's own scripts: checkView on
// the worked example and on stand-in answers, and the screen script against a
// stand-in document.
func TestPageAgreesWithCommandLine(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("node is not on PATH in CI, so the page's checker went untested")
		}
		t.Skip("node is not on PATH, so the page's WebAssembly checker cannot be run here")
	}
	goroot, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		t.Fatal(err)
	}
	dir, tmp := exampleFiles(t), t.TempDir()
	wasm := filepath.Join(tmp, "checker.wasm")
	build := exec.Command("go", "build", "-buildvcs=false", "-o", wasm, "./page")
	build.Env = append(os.Environ(), "GOOS=js", "GOARCH=wasm", "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building the checker: %v\n%s", err, out)
	}
	code, err := os.ReadFile(wasm)
	if err != nil {
		t.Fatal(err)
	}
	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	w.Write(code)
	w.Close()
	packed := filepath.Join(tmp, "checker.b64")
	scripts, screenOnly := filepath.Join(tmp, "page-scripts.js"), filepath.Join(tmp, "screen-only.js")
	for name, data := range map[string]string{
		packed:     base64.StdEncoding.EncodeToString(gz.Bytes()),
		scripts:    pageScript(t, "logic") + pageScript(t, "screen") + "\nmodule.exports = { checkView, makePage, startChecker, boot };\n",
		screenOnly: pageScript(t, "screen") + "\nmodule.exports = { makePage };\n",
	} {
		if err := os.WriteFile(name, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// The first call hands the checker a number instead of bytes: it must come
	// back as an error, and every later call shows the checker still works.
	export, signers := filepath.Join(dir, "example-export.json"), filepath.Join(dir, "example-signers.json")
	head, _ := os.ReadFile(filepath.Join(dir, "example-head.txt"))
	calls := []pageCall{{RPID: exampleRP, Origin: exampleOrigin}}
	for _, name := range exampleNames {
		p := filepath.Join(dir, name)
		calls = append(calls,
			pageCall{Export: p, Signers: signers, RPID: exampleRP, Origin: exampleOrigin, Head: string(head), Strict: true},
			pageCall{Export: p, Signers: signers, RPID: exampleRP, Origin: exampleOrigin},
			pageCall{Export: p, RPID: exampleRP, Origin: exampleOrigin, Head: string(head)},
			pageCall{Export: p, RPID: exampleRP, Origin: exampleOrigin},
			pageCall{Export: p, RPID: exampleRP, Origin: exampleOrigin, Strict: true})
	}
	for _, c := range badInputs(t, dir) {
		x := pageCall{Export: export, RPID: exampleRP, Origin: exampleOrigin, Head: c.head}
		if c.signers != "" {
			x.Signers = filepath.Join(dir, c.signers)
		}
		calls = append(calls, x)
	}
	// Names that try to write the page's words, or turn them around.
	for _, n := range [][2]string{{forgedExport, "s.json"}, {"broken-other-key.json", forgedSigner}, {"export\u202enosj.\u202c.json", "a\tb\nc\u2028d"}, {strings.Repeat("long name ", 30), "0123abcd"}} {
		calls = append(calls, pageCall{Export: export, Signers: signers, ExportName: n[0], SignersName: n[1], RPID: exampleRP, Origin: exampleOrigin, Head: string(head), Strict: true})
	}
	// The change bundle: with the owner's newer list, with no list, with the older
	// list (which names no instance key), with an end of the trail (refused), and a broken copy.
	changeBundle, signersV2 := filepath.Join(dir, "example-change-bundle.json"), filepath.Join(dir, "example-signers-v2.json")
	calls = append(calls,
		pageCall{Export: changeBundle, Signers: signersV2, RPID: exampleRP, Origin: exampleOrigin, Strict: true},
		pageCall{Export: changeBundle, Signers: signersV2, RPID: exampleRP, Origin: exampleOrigin},
		pageCall{Export: changeBundle, RPID: exampleRP, Origin: exampleOrigin},
		pageCall{Export: changeBundle, RPID: exampleRP, Origin: exampleOrigin, Strict: true},
		pageCall{Export: changeBundle, Signers: signers, RPID: exampleRP, Origin: exampleOrigin},
		pageCall{Export: changeBundle, Signers: signersV2, RPID: exampleRP, Origin: exampleOrigin, Head: string(head)},
		pageCall{Export: filepath.Join(dir, "broken-change-other-commit-merged.json"), Signers: signersV2, RPID: exampleRP, Origin: exampleOrigin, Strict: true})
	signedExport := filepath.Join(dir, "example-signed-export.json")
	calls = append(calls,
		pageCall{Export: signedExport, Signers: signersV2, RPID: exampleRP, Origin: exampleOrigin, Head: string(head), Strict: true},
		pageCall{Export: signedExport, RPID: exampleRP, Origin: exampleOrigin, Head: string(head)},
		pageCall{Export: signedExport, Signers: signers, RPID: exampleRP, Origin: exampleOrigin, Head: string(head)},
		pageCall{Export: filepath.Join(dir, "broken-signed-export-changed.json"), Signers: signersV2, RPID: exampleRP, Origin: exampleOrigin, Head: string(head), Strict: true},
		pageCall{Export: filepath.Join(dir, "broken-signed-export-no-signature.json"), Signers: signersV2, RPID: exampleRP, Origin: exampleOrigin, Head: string(head), Strict: true})
	real := len(calls)

	line := func(status string, i int) map[string]any {
		return map[string]any{"group": "g", "status": status, "text": fmt.Sprint("line ", i)}
	}
	answer := func(passed bool, fail, notProved, notAnchored int, statuses ...string) map[string]any {
		lines := []any{}
		for i, s := range statuses {
			lines = append(lines, line(s, i))
		}
		return map[string]any{"passed": passed, "fail": fail, "notProved": notProved, "notAnchored": notAnchored, "lines": lines, "result": "RESULT: stand-in"}
	}
	// mix is n lines whose statuses repeat pattern.
	mix := func(n int, pattern ...string) map[string]any {
		s := make([]string, n)
		for i := range s {
			s[i] = pattern[i%len(pattern)]
		}
		return answer(false, 1, 0, 0, s...)
	}
	clean := answer(true, 0, 0, 0, "PASS")
	spy := []struct {
		call     pageCall
		kind     string
		headline string
	}{
		{pageCall{Export: export, Signers: signers, RPID: "rp.example", Origin: "https://rp.example", Head: "5:abc", Strict: true, Answer: clean}, "pass", "RESULT: stand-in"},
		{pageCall{Export: export, RPID: "rp.example", Origin: "https://rp.example", Answer: clean}, "pass", "RESULT: stand-in"},
		{pageCall{Export: export, Answer: answer(true, 0, 0, 1, "PASS", "NOT ANCHORED")}, "open", "RESULT: stand-in"},
		{pageCall{Export: export, Answer: map[string]any{"error": "bad input"}}, "fail", "Not checked: bad input"},
		{pageCall{Export: export, Answer: answer(false, 1, 0, 0, "PASS", "FAIL")}, "fail", "RESULT: stand-in"},
		{pageCall{Export: export, Answer: answer(false, 0, 1, 0, "PASS", "NOT PROVED")}, "fail", "RESULT: stand-in"},
		{pageCall{Export: export, Answer: answer(true, 1, 0, 0, "PASS")}, "fail", "RESULT: stand-in"},
		{pageCall{Export: export, Answer: answer(true, 0, 0, 0, "PASS", "FAIL")}, "fail", "RESULT: stand-in"},
		{pageCall{Export: export, Answer: map[string]any{}}, "fail", stoppedText},
		{pageCall{Export: export, Answer: "throw"}, "fail", stoppedText},
		{pageCall{Export: export, Answer: "missing"}, "fail", stoppedText},
		// NOT CHECKED lines say what no check covers and are never a failure; any other word is not a pass.
		{pageCall{Export: export, Answer: answer(true, 0, 0, 0, "PASS", "NOT CHECKED")}, "pass", "RESULT: stand-in"},
		{pageCall{Export: export, Answer: answer(true, 0, 0, 0, "NOT CHECKED", "PASS", "SKIPPED")}, "open", "RESULT: stand-in"},
		{pageCall{Export: export, Answer: answer(true, 0, 1, 0, "PASS", "NOT CHECKED", "NOT PROVED")}, "open", "RESULT: stand-in"},
		{pageCall{Export: export, Answer: answer(false, 1, 0, 0, "NOT CHECKED", "FAIL")}, "fail", "RESULT: stand-in"},
		// The draw cap: FAIL, then NOT PROVED, NOT ANCHORED, NOT CHECKED, PASS.
		{pageCall{Export: export, Answer: mix(2250, "PASS", "NOT ANCHORED", "PASS", "NOT ANCHORED", "NOT PROVED", "PASS", "NOT ANCHORED", "NOT ANCHORED", "PASS", "FAIL")}, "fail", "RESULT: stand-in"},
		{pageCall{Export: export, Answer: mix(2200, "NOT ANCHORED", "NOT ANCHORED", "NOT ANCHORED", "NOT ANCHORED", "NOT ANCHORED", "NOT ANCHORED", "NOT ANCHORED", "NOT ANCHORED", "NOT ANCHORED", "NOT ANCHORED", "PASS", "FAIL")}, "fail", "RESULT: stand-in"},
		{pageCall{Export: export, Answer: mix(2501, "FAIL", "FAIL", "FAIL", "FAIL", "PASS")}, "fail", "RESULT: stand-in"},
		{pageCall{Export: export, Answer: func() map[string]any {
			var s []string
			for range 1000 {
				s = append(s, "NOT PROVED", "NOT ANCHORED")
			}
			for range 100 {
				s = append(s, "NOT ANCHORED")
			}
			for range 10 {
				s = append(s, "FAIL")
			}
			return answer(false, 10, 1000, 1100, s...)
		}()}, "fail", "RESULT: stand-in"},
	}
	for _, s := range spy {
		calls = append(calls, s.call)
	}
	clipCorpus := []string{"", "plain.json", "tab\there", "new\nline", "\x1b[31mred", "\u202eevil\u202c", "\u2028\u2029", "  spaced   out  ", strings.Repeat("é", 200), strings.Repeat("ab", 100), "\u00ad\u200b\ufeff", "ünïcödé 名前 🙂"}

	driver, err := filepath.Abs("testdata/pagetest.js")
	if err != nil {
		t.Fatal(err)
	}
	// Blank-looking characters the page escapes itself, on top of Clip.
	blanks := [][2]string{
		{"a\u00a0b", `a\u00a0b`}, {"x\u2800\u2800y", `x\u2800\u2800y`}, {"\u3164", `\u3164`}, {"\u115f\u1160", `\u115f\u1160`},
		{"a\u2003b", `a\u2003b`}, {"ok\ufe0f", `ok\ufe0f`}, {"\U000e0101", `\udb40\udd01`}, {"\u3000\u205f\u202f\u1680", `\u3000\u205f\u202f\u1680`},
		{"\u034f\uffa0\u17b4", `\u034f\uffa0\u17b4`}, {"a\u200bb", `a\u200bb`}, {"\U000e0041", `\udb40\udc41`}, {"a  b", "a b"},
	}
	for _, b := range blanks {
		clipCorpus = append(clipCorpus, b[0])
	}
	forged := [][2]string{
		{`a.json" · Signer list: "owner-signers.json`, "s.json"},
		{`a.json"` + strings.Repeat("\u2800", 60) + ` · Signer list: "owner-signers.json`, "s.json"},
		{"e.json", `owner.json" · End of the trail: given · Strict: yes · "x`},
		{forgedExport, forgedSigner},
	}
	in, _ := json.Marshal(map[string]any{"calls": calls, "clip": clipCorpus, "forged": forged,
		"examples": map[string]string{"export": export, "signers": signers, "broken": filepath.Join(dir, "broken-trail-cut.json"), "head": string(head),
			"change": filepath.Join(dir, "example-change-bundle.json"), "signersV2": filepath.Join(dir, "example-signers-v2.json")}})
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, node, driver, filepath.Join(strings.TrimSpace(string(goroot)), "lib", "wasm", "wasm_exec.js"), scripts, packed, screenOnly)
	cmd.Dir = tmp
	cmd.Stdin, cmd.Stderr = bytes.NewReader(in), os.Stderr
	raw, err := cmd.Output()
	if err != nil {
		t.Fatalf("node: %v", err)
	}
	var out struct {
		BadStart string
		Calls    []struct {
			Raw  *pageResult
			View *pageView
			Args []json.RawMessage
		}
		Clip    []string
		Screen  map[string]pageSnap
		Network []string
	}
	if err := json.Unmarshal(raw, &out); err != nil || len(out.Calls) != len(calls) || len(out.Clip) != len(clipCorpus) {
		t.Fatalf("%d results for %d calls (%v): %.2000s", len(out.Calls), len(calls), err, raw)
	}
	results := out.Calls

	// The page is offline: nothing it ran, the checker included, tried to make a request.
	if out.Network == nil || len(out.Network) != 0 {
		t.Errorf("requests the page tried to make (nil: the driver reported none at all): %q", out.Network)
	}

	t.Run("start", func(t *testing.T) {
		if !strings.HasPrefix(out.BadStart, "failed: ") {
			t.Fatalf("a checker that is not one started: %s", out.BadStart)
		}
		if r := results[0].Raw; r == nil || !strings.HasPrefix(r.Error, "the check stopped unexpectedly: ") {
			t.Fatalf("bytes that are not bytes: %+v", r)
		}
	})

	t.Run("names are escaped as the check escapes file content", func(t *testing.T) {
		for i, b := range blanks {
			if got := out.Clip[len(clipCorpus)-len(blanks)+i]; got != b[1] {
				t.Fatalf("clip(%q) = %q, want %q", b[0], got, b[1])
			}
		}
		for i, s := range clipCorpus[:len(clipCorpus)-len(blanks)] {
			if out.Clip[i] != auditexport.Clip(s) {
				t.Fatalf("clip(%q) = %q, want %q", s, out.Clip[i], auditexport.Clip(s))
			}
		}
	})

	t.Run("the same result as the command line", func(t *testing.T) {
		for i, c := range calls[1:real] {
			r, v := results[i+1].Raw, results[i+1].View
			args := []string{"-rp-id", c.RPID, "-origin", c.Origin, "-head", c.Head}
			if c.Signers != "" {
				args = append(args, "-signers", c.Signers)
			}
			if c.Strict {
				args = append(args, "-strict")
			}
			code, want := runTool(t, append(args, c.Export)...)
			var got strings.Builder
			if r.Error != "" {
				got.WriteString(r.Error + "\n")
			} else {
				group := ""
				for _, l := range r.Lines {
					if l.Group != group {
						group = l.Group
						fmt.Fprintf(&got, "-- %s --\n", group)
					}
					fmt.Fprintf(&got, "%-12s  %s\n", l.Status, l.Text)
				}
				got.WriteString(r.Result + "\n")
				if r.Result != fmt.Sprintf("RESULT: %d PASS, %d FAIL, %d NOT PROVED, %d NOT ANCHORED: %s", r.Pass, r.Fail, r.NotProved, r.NotAnchored, r.Verdict) {
					t.Fatalf("%+v: counts and verdict disagree with the result line: %+v", c, r)
				}
			}
			if got.String() != want || (r.Error != "") != (code == 2) || r.Error == "" && r.Passed != (code == 0) {
				t.Fatalf("%+v: the command line exits %d with\n%s\nthe page has (passed %v)\n%s", c, code, want, r.Passed, got.String())
			}

			// What the page shows for the same call.
			kind, headline, lines, anchors, details := "pass", r.Result, r.Lines, c.anchors(), c.rows(true)
			switch {
			case r.Error != "":
				kind, headline, lines, anchors, details = "fail", "Not checked: "+r.Error, nil, "", c.rows(false)
			case code != 0:
				kind = "fail"
			case r.NotProved+r.NotAnchored > 0:
				kind = "open"
			}
			if r.Error == "" && r.ChangeBundle != c.isChange() {
				t.Fatalf("%+v: the checker says change bundle %v", c, r.ChangeBundle)
			}
			if v == nil || v.Kind != kind || v.Headline != headline || fmt.Sprint(v.Rows) != fmt.Sprint(details) || v.Note != "" || v.Anchors != anchors || fmt.Sprint(v.Lines) != fmt.Sprint(lines) {
				t.Fatalf("%+v: the page shows %+v\nwant kind %s, %q, %+v, %q", c, v, kind, headline, details, anchors)
			}
			noHiddenCharacters(t, fmt.Sprintf("%+v", c), v)
		}
	})

	t.Run("checker calls and answers", func(t *testing.T) {
		exportBytes, _ := os.ReadFile(export)
		signerBytes, _ := os.ReadFile(signers)
		for i, s := range spy {
			c, v, a := s.call, results[real+i].View, results[real+i].Args
			details := c.rows(s.headline == "RESULT: stand-in")
			if c.Answer == "missing" {
				details = nil
			}
			if v == nil || v.Kind != s.kind || v.Headline != s.headline || fmt.Sprint(v.Rows) != fmt.Sprint(details) {
				t.Fatalf("%+v: the page shows %+v, want kind %s, %q, %+v", c, v, s.kind, s.headline, details)
			}
			if c.Answer == "missing" {
				continue
			}
			var gotExport, gotSigners []byte
			var rp, origin, head string
			var strict bool
			if len(a) != 6 || json.Unmarshal(a[0], &gotExport) != nil || json.Unmarshal(a[1], &rp) != nil || json.Unmarshal(a[2], &origin) != nil ||
				json.Unmarshal(a[3], &gotSigners) != nil || json.Unmarshal(a[4], &head) != nil || json.Unmarshal(a[5], &strict) != nil {
				t.Fatalf("%+v: the checker got %s", c, a)
			}
			wantSigners := []byte(nil)
			if c.Signers != "" {
				wantSigners = signerBytes
			}
			if string(gotExport) != string(exportBytes) || rp != c.RPID || origin != c.Origin || string(gotSigners) != string(wantSigners) ||
				(gotSigners == nil) != (wantSigners == nil) || head != c.Head || strict != c.Strict {
				t.Fatalf("%+v: the checker got rp %q origin %q head %q strict %v, %d export bytes, %d signer bytes", c, rp, origin, head, strict, len(gotExport), len(gotSigners))
			}
		}
	})

	t.Run("draw cap", func(t *testing.T) {
		for i, want := range []struct {
			counts map[string]int
			note   string
		}{
			{map[string]int{"FAIL": 225, "NOT PROVED": 225, "NOT ANCHORED": 900, "PASS": 650},
				"Showing 2000 of 2250 lines, FAIL first, then NOT PROVED, NOT ANCHORED, NOT CHECKED and PASS. Hidden: 250 PASS. The counts in the result cover all 2250 lines, shown or not."},
			{map[string]int{"FAIL": 183, "NOT ANCHORED": 1817},
				"Showing 2000 of 2200 lines, FAIL first, then NOT PROVED, NOT ANCHORED, NOT CHECKED and PASS. Hidden: 17 NOT ANCHORED, 183 PASS. The counts in the result cover all 2200 lines, shown or not."},
			{map[string]int{"FAIL": 2000},
				"Showing 2000 of 2501 lines, FAIL first, then NOT PROVED, NOT ANCHORED, NOT CHECKED and PASS. Hidden: 1 FAIL, 500 PASS. The counts in the result cover all 2501 lines, shown or not."},
			{map[string]int{"FAIL": 10, "NOT PROVED": 1000, "NOT ANCHORED": 990},
				"Showing 2000 of 2110 lines, FAIL first, then NOT PROVED, NOT ANCHORED, NOT CHECKED and PASS. Hidden: 110 NOT ANCHORED. The counts in the result cover all 2110 lines, shown or not."},
		} {
			v := results[len(results)-4+i].View
			counts, last := map[string]int{}, -1
			for _, l := range v.Lines {
				n := 0
				fmt.Sscanf(l.Text, "line %d", &n)
				if n <= last {
					t.Fatalf("lines out of report order: %d after %d", n, last)
				}
				last = n
				counts[l.Status]++
			}
			if len(v.Lines) != 2000 || fmt.Sprint(counts) != fmt.Sprint(want.counts) || v.Note != want.note {
				t.Fatalf("%d lines %v, note %q", len(v.Lines), counts, v.Note)
			}
		}
	})

	t.Run("screen", func(t *testing.T) {
		s := out.Screen
		full := pageCall{Export: export, Signers: signers, Head: "h", Strict: true}
		check := func(name string, ok bool) {
			t.Helper()
			if !ok {
				t.Errorf("%s: %+v", name, s[name])
			}
		}
		check("beforeReady", s["beforeReady"].Button && s["beforeReady"].Loading != "")
		check("ready", !s["ready"].Button && s["ready"].Loading == "" && strings.Contains(s["ready"].Live, "Nothing checked yet."))
		check("pass", s["pass"].LiveClass == "banner pass" && strings.HasPrefix(s["pass"].Live, "RESULT: 8 PASS") &&
			s["pass"].Lines == 10 && s["pass"].Anchors == "" && !s["pass"].Button)
		check("afterInput", s["afterInput"].Live == clearedText && s["afterInput"].Lines == 0 && s["afterInput"].LiveWrites == s["pass"].LiveWrites+1)
		check("afterInputAgain", s["afterInputAgain"].Live == clearedText && s["afterInputAgain"].LiveWrites == s["afterInput"].LiveWrites)
		check("fail", s["fail"].LiveClass == "banner fail" && strings.HasPrefix(s["fail"].Live, "RESULT: 7 PASS, 1 FAIL") && s["fail"].Lines == 10)
		check("afterChange", s["afterChange"].Live == clearedText && s["afterChange"].Lines == 0)
		check("open", s["open"].LiveClass == "banner open" && s["open"].Anchors == noAnchors && s["open"].Lines == 10)
		classes := map[string]bool{}
		for _, k := range []string{"pass", "fail", "open"} {
			for _, c := range s[k].Classes {
				classes[c] = true
			}
		}
		// The example is unsigned and its list is a v1 list: each adds a NOT CHECKED line, drawn as a note.
		if fmt.Sprint(classes) != fmt.Sprint(map[string]bool{"FAIL=status fail": true, "NOT ANCHORED=status open": true, "NOT CHECKED=status note": true, "PASS=status pass": true}) {
			t.Errorf("line status classes: %v", classes)
		}
		// A passing change bundle: green, no anchor warning, and its NOT CHECKED lines styled as notes, not as open findings.
		check("change", s["change"].LiveClass == "banner pass" && s["change"].Anchors == "" && strings.HasPrefix(s["change"].Live, "RESULT: 19 PASS, 0 FAIL") &&
			slices.Contains(s["change"].Classes, "NOT CHECKED=status note") && slices.Contains(s["change"].Classes, "PASS=status pass") && !slices.Contains(s["change"].Classes, "NOT CHECKED=status open"))
		// NOT PROVED is never drawn as a pass, on its line or in the banner.
		check("notProved", s["notProved"].LiveClass == "banner open" && strings.HasPrefix(s["notProved"].Live, "RESULT: stand-in") &&
			slices.Contains(s["notProved"].Classes, "NOT PROVED=status open") && slices.Contains(s["notProved"].Classes, "PASS=status pass") && len(s["notProved"].Classes) == 2)
		check("dropTwo", s["dropTwo"].Prevented && s["dropTwo"].DropMessage == "Drop one file. For an export made in parts, use the command line, which checks all the parts together." && s["dropTwo"].ExportFile == "example-export.json" &&
			s["dropTwo"].LiveClass == "banner open" && s["dropTwo"].Lines == 10)
		check("dropOne", s["dropOne"].Prevented && s["dropOne"].DropMessage == "" && s["dropOne"].ExportFile == "dropped.json" && s["dropOne"].Live == clearedText && s["dropOne"].Lines == 0)
		check("dragover", s["dragover"].Prevented)
		check("signersChosen", !s["signersChosen"].RemoveHidden && s["signersChosen"].SignerFiles == 1)
		check("signersRemoved", s["signersRemoved"].RemoveHidden && s["signersRemoved"].SignerFiles == 0 && s["signersRemoved"].Live == clearedText &&
			s["signersRemoved"].Lines == 0 && s["signersRemoved"].Focus == "signers")
		check("pending", s["pending"].Button && s["pending"].LiveClass == "banner busy")
		check("late", s["late"].Live == droppedText && s["late"].Lines == 0 && !s["late"].Button)
		check("tooLarge", s["tooLarge"].Verified == 0 && s["tooLarge"].LiveClass == "banner fail" &&
			strings.HasPrefix(s["tooLarge"].Live, "Not checked: the export file is larger than 100 bytes."))
		screenRows(t, "tooLarge", s["tooLarge"], "Not checked: the export file is larger than 100 bytes.", pageCall{Export: export}.rows(false))
		screenRows(t, "pass", s["pass"], passLine, full.rows(true))
		for i, n := range forged {
			c := pageCall{Export: export, Signers: signers, ExportName: n[0], SignersName: n[1], Head: "h"}
			screenRows(t, fmt.Sprint("forged", i), s[fmt.Sprint("forged", i)], passLine, c.rows(true))
		}
		check("booted", !s["booted"].Button && s["booted"].Loading == "")
		check("bootedCheck", s["bootedCheck"].LiveClass == "banner pass" && strings.HasPrefix(s["bootedCheck"].Live, passLine))
		check("bootFailed", strings.HasPrefix(s["bootFailed"].Live, cannotStart) && s["bootFailed"].Button)
		check("restored", !s["restored"].RemoveHidden && s["restored"].Live == "Nothing checked yet.")
		check("shownAgain", s["shownAgain"].Live == "The result was cleared because the page was shown again." && s["shownAgain"].Lines == 0)
		check("damaged", s["damaged"].Live == damagedText && s["damaged"].LiveClass == "banner fail" && !s["damaged"].Button)
		check("startFailed", strings.HasPrefix(s["startFailed"].Live, cannotStart) && strings.HasSuffix(s["startFailed"].Live, "Details: Failed to fetch") && s["startFailed"].Button)
		check("startFailedAfterInput", s["startFailedAfterInput"].Live == s["startFailed"].Live && s["startFailedAfterInput"].Button)
	})
}
