package main

import (
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// onePage is the most lines the result of a worked example file may take: the
// verdict, the counts and every line fit one page. The longest today is the
// change bundle with its list, 37 lines.
const onePage = 40

// resultLine is the last line of every report: the four counts, then the verdict.
var resultLine = regexp.MustCompile(`^RESULT: ([0-9]+) PASS, ([0-9]+) FAIL, ([0-9]+) NOT PROVED, ([0-9]+) NOT ANCHORED: (.+)$`)

// The result of each worked example file fits one page, checked as the
// plain-words page tells a reader to and with nothing but the file, and ends
// with the verdict and the four counts. The counts are the lines of each kind,
// and a NOT PROVED or NOT ANCHORED line is never read as a pass: the verdict
// says so, and under -strict it fails.
func TestResultFitsOnePage(t *testing.T) {
	dir := exampleFiles(t)
	head := strings.TrimSpace(string(examples(t)["example-head.txt"]))
	dated := strings.TrimSpace(string(examples(t)["example-head-dated.txt"]))
	path := func(name string) string { return filepath.Join(dir, name) }
	plain := []string{"-rp-id", exampleRP, "-origin", exampleOrigin}
	var runs [][]string
	for name := range examples(t) {
		var with [][]string
		switch {
		case strings.HasSuffix(name, ".txt") || strings.Contains(name, "signers"):
			continue // a head or a signer list, given with the files below
		case name == "example-export-dated.json":
			for _, list := range []string{"example-signers-v3.json", "broken-signers-v3-revoked.json", "broken-signers-v3-other-workspace.json"} {
				with = append(with, []string{"-signers", path(list), "-head", dated, "-strict"})
			}
		case strings.Contains(name, "change"):
			with = append(with, []string{"-signers", path("example-signers-v2.json"), "-strict"})
		case strings.Contains(name, "signed-export"):
			with = append(with, []string{"-signers", path("example-signers-v2.json"), "-head", head, "-strict"})
		case strings.HasPrefix(name, "example-export") || strings.HasPrefix(name, "broken-"):
			with = append(with, []string{"-signers", path("example-signers.json"), "-head", head, "-strict"})
		default:
			t.Fatalf("%s: a worked example file this test does not know how to check", name)
		}
		with = append(with, nil, []string{"-strict"})
		for _, w := range with {
			runs = append(runs, append(append(append([]string(nil), plain...), w...), path(name)))
		}
	}
	if len(runs) < 38 {
		t.Fatalf("only %d runs: the worked example is missing files", len(runs))
	}
	clean := "nothing failed, and nothing was left unproved or unanchored"
	for _, args := range runs {
		code, out := runTool(t, args...)
		lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
		m := resultLine.FindStringSubmatch(lines[len(lines)-1])
		if len(lines) > onePage || m == nil {
			t.Errorf("%v: %d lines (at most %d), last %q", args, len(lines), onePage, lines[len(lines)-1])
			continue
		}
		counted := map[string]int{}
		for _, l := range lines[:len(lines)-1] {
			for _, status := range []string{"PASS", "FAIL", "NOT PROVED", "NOT ANCHORED"} {
				if strings.HasPrefix(l, status+" ") {
					counted[status]++
				}
			}
		}
		for i, status := range []string{"PASS", "FAIL", "NOT PROVED", "NOT ANCHORED"} {
			if n, _ := strconv.Atoi(m[i+1]); n != counted[status] {
				t.Errorf("%v: the result counts %d %s, the report has %d such lines", args, n, status, counted[status])
			}
		}
		open, strict := counted["NOT PROVED"]+counted["NOT ANCHORED"], args[len(args)-2] == "-strict"
		switch {
		case open > 0 && strings.HasPrefix(m[5], clean):
			t.Errorf("%v: %d lines not proved or not anchored, yet the verdict is %q", args, open, m[5])
		case open > 0 && strict && code != 1:
			t.Errorf("%v: %d lines not proved or not anchored under -strict, yet exit %d", args, open, code)
		case open > 0 && counted["FAIL"] == 0 && !strict && !strings.HasPrefix(m[5], "nothing failed; read the NOT PROVED and NOT ANCHORED lines for what this does not show"):
			t.Errorf("%v: the verdict %q does not send the reader to the NOT PROVED and NOT ANCHORED lines", args, m[5])
		case open == 0 && counted["FAIL"] == 0 && (code != 0 || !strings.HasPrefix(m[5], clean)):
			t.Errorf("%v: nothing open or failed, yet exit %d, %q", args, code, m[5])
		}
	}
}
