package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// exampleHeads writes the list of heads an owner kept for the worked example:
// events 3 and 5 with the date each came in, and a comment.
func exampleHeads(t *testing.T, dir string) string {
	t.Helper()
	b := exampleBundle(t)
	path := filepath.Join(dir, "example-heads.txt")
	list := fmt.Sprintf("# heads kept for ws-example\n5:%s 2026-10-02\n3:%s 2026-10-01\n", b.Events[4].Hash, b.Events[2].Hash)
	if err := os.WriteFile(path, []byte(list), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestSavedHeadsOnTheCommandLine(t *testing.T) {
	dir := exampleFiles(t)
	heads, b := exampleHeads(t, dir), exampleBundle(t)
	args := []string{"-rp-id", exampleRP, "-origin", exampleOrigin, "-signers", filepath.Join(dir, "example-signers.json"), "-heads", heads, "-strict"}

	code, out := runTool(t, append(args, filepath.Join(dir, "example-export.json"))...)
	for _, l := range []string{
		fmt.Sprintf(`PASS          event 3 matches the head you saved, 3:%s (the list's note: "2026-10-01")`, b.Events[2].Hash),
		fmt.Sprintf(`PASS          event 5 matches the head you saved, 5:%s (the list's note: "2026-10-02")`, b.Events[4].Hash),
		"PASS          the trail ends at the newest head you saved (event 5)",
		"RESULT: 10 PASS, 0 FAIL, 0 NOT PROVED, 0 NOT ANCHORED: nothing failed, and nothing was left unproved or unanchored; the NOT CHECKED lines say what no check here covers",
	} {
		if code != 0 || !strings.Contains(out, "\n"+l+"\n") {
			t.Fatalf("exit %d, want line %q in:\n%s", code, l, out)
		}
	}
	if strings.Contains(out, "end of the trail not anchored") {
		t.Fatalf("the saved heads anchor the end:\n%s", out)
	}

	// The trail cut after event 4, with the file's own head moved to match.
	code, out = runTool(t, append(args, filepath.Join(dir, "broken-trail-cut.json"))...)
	want := fmt.Sprintf(`FAIL          you saved 5:%s (the list's note: "2026-10-02") as a head, but this export says the trail ended at event 4, before it: the trail was cut or rewritten, or this export is older than that head; make a new export`, b.Events[4].Hash)
	if code != 1 || !strings.Contains(out, "\n"+want+"\n") {
		t.Fatalf("exit %d, want %q in:\n%s", code, want, out)
	}

	// Usage errors: a list with a bad line, a change bundle, -print-signers.
	bad := filepath.Join(dir, "bad-heads.txt")
	large := filepath.Join(dir, "large-heads.txt")
	if err := os.WriteFile(bad, []byte("# kept\n"+b.Events[4].Hash+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(large, []byte(strings.Repeat("#", 1<<20+1)), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{append(args[:len(args)-3:len(args)-3], "-heads", bad, filepath.Join(dir, "example-export.json")), "saved heads: line 2 is not SEQUENCE:HASH (a sequence from 1, a colon, then the hash in 64 hex characters)\n"},
		{append(changeArgs(dir), "-heads", heads, filepath.Join(dir, "example-change-bundle.json")), "a change bundle holds a pick of events, not a whole trail, so it cannot be compared with saved heads: leave them out\n"},
		{[]string{"-print-signers", "-heads", heads, filepath.Join(dir, "example-export.json")}, "-print-signers checks nothing, so it takes no -heads\n"},
		{append(args[:len(args)-3:len(args)-3], "-heads", filepath.Join(dir, "missing.txt"), filepath.Join(dir, "example-export.json")), "no such file or directory\n"},
		{append(args[:len(args)-3:len(args)-3], "-heads", large, filepath.Join(dir, "example-export.json")), large + " is larger than 1048576 bytes\n"},
	} {
		if code, out := runTool(t, c.args...); code != 2 || !strings.HasSuffix(out, c.want) {
			t.Fatalf("%q: exit %d:\n%s", c.args, code, out)
		}
	}
}

// A cut trail: the owner saved head 7, and the trail was later cut
// back to event 5. However the list's line ends were mangled on the way, the
// tool must fail or refuse, never pass.
func TestSavedHeadsSecondHeadOnALineIsNeverANote(t *testing.T) {
	dir := exampleFiles(t)
	b := exampleBundle(t)
	five, seven := "5:"+b.Events[4].Hash, "7:"+strings.Repeat("ab", 32)
	args := []string{"-rp-id", exampleRP, "-origin", exampleOrigin, "-signers", filepath.Join(dir, "example-signers.json")}
	more := "saved heads: line 1 holds more than one head, or a hash in its note: put each head on a line of its own and keep hashes out of notes\n"
	cut := "\nFAIL          you saved " + seven + " as a head, but this export says the trail ended at event 5, before it: the trail was cut or rewritten, or this export is older than that head; make a new export\n"
	for _, c := range []struct {
		name, list string
		code       int
		want       string
	}{
		{"one line, a space", five + " " + seven + "\n", 2, more},
		{"one line, a tab", five + "\t" + seven + "\n", 2, more},
		{"one line, a date between", five + " 2026-10-02 " + seven + "\n", 2, more},
		{"carriage returns only", five + "\r" + seven + "\r", 1, cut},
		{"line separator", five + string(rune(0x2028)) + seven, 1, cut},
		{"next line", five + string(rune(0x85)) + seven, 1, cut},
	} {
		path := filepath.Join(dir, "cut-heads.txt")
		if err := os.WriteFile(path, []byte(c.list), 0o644); err != nil {
			t.Fatal(err)
		}
		code, out := runTool(t, append(args, "-heads", path, filepath.Join(dir, "example-export.json"))...)
		if code != c.code || !strings.Contains(out, c.want) || strings.Contains(out, "RESULT: ") && c.code != 1 {
			t.Fatalf("%s: exit %d (want %d and %q):\n%s", c.name, code, c.code, c.want, out)
		}
	}
}

// An empty -heads value would check no saved heads; it is refused. An empty -head stays as it was.
func TestEmptyHeadsValueIsRefused(t *testing.T) {
	dir := exampleFiles(t)
	export := filepath.Join(dir, "example-export.json")
	want := "-heads was given an empty file name, so it would check no saved heads: name the file, or leave -heads out\n"
	for _, args := range [][]string{{"-heads", ""}, {"-heads="}, {"-print-signers", "-heads", ""}} {
		base := []string{"-rp-id", exampleRP, "-origin", exampleOrigin}
		if args[0] == "-print-signers" {
			base = nil
		}
		if code, out := runTool(t, append(append(base, args...), export)...); code != 2 || out != want {
			t.Fatalf("%q: exit %d:\n%s", args, code, out)
		}
	}
	if code, out := runTool(t, "-rp-id", exampleRP, "-origin", exampleOrigin, "-head", "", export); code != 0 || !strings.Contains(out, "end of the trail not anchored: the export's own chain head is all there is") {
		t.Fatalf("-head \"\": exit %d:\n%s", code, out)
	}
}
