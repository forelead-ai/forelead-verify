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
	"strings"
	"testing"
	"time"
)

// TestPageTakesSavedHeads runs the page's checker under Node with end-of-the-
// trail fields that hold one head or a list of saved heads, and requires the
// command line's lines and result for the same input: -head for one head,
// -heads with a file holding the field's text for a list.
func TestPageTakesSavedHeads(t *testing.T) {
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
	packed, scripts := filepath.Join(tmp, "checker.b64"), filepath.Join(tmp, "page-scripts.js")
	for name, data := range map[string]string{
		packed:  base64.StdEncoding.EncodeToString(gz.Bytes()),
		scripts: pageScript(t, "logic") + pageScript(t, "screen") + "\nmodule.exports = { checkView, startChecker };\n",
	} {
		if err := os.WriteFile(name, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	b := exampleBundle(t)
	h3, h5 := b.Events[2].Hash, b.Events[4].Hash
	export, broken, change := filepath.Join(dir, "example-export.json"), filepath.Join(dir, "broken-trail-cut.json"), filepath.Join(dir, "example-change-bundle.json")
	signers, signersV2 := filepath.Join(dir, "example-signers.json"), filepath.Join(dir, "example-signers-v2.json")
	seven := "7:" + strings.Repeat("ab", 32)
	list := fmt.Sprintf("# kept\n3:%s 2026-10-01\n5:%s 2026-10-02\n", h3, h5)
	calls := []struct {
		call pageCall
		list bool   // the field must be read as a list of saved heads
		want string // a line the command line prints for it
	}{
		{pageCall{Export: export, Signers: signers, Head: list, Strict: true}, true, "PASS          the trail ends at the newest head you saved (event 5)"},
		{pageCall{Export: broken, Signers: signers, Head: list, Strict: true}, true, "you saved 5:" + h5},
		{pageCall{Export: export, Signers: signers, Head: "5:" + h5, Strict: true}, false, "PASS          the trail ends at the head you gave (event 5"},
		{pageCall{Export: export, Signers: signers, Head: " 3:" + h3 + "\n", Strict: true}, false, "NOT ANCHORED  events 4 to 5 come after the head you gave"},
		{pageCall{Export: export, Head: h5}, false, "PASS          the trail ends at the head you gave (event 5"},
		{pageCall{Export: export, Head: "5:" + h5 + " 2026-10-02"}, true, "PASS          the trail ends at the newest head you saved (event 5)"},
		{pageCall{Export: export, Head: "5:" + h5 + "\u00a0note"}, true, `(the list's note: "note")`},
		{pageCall{Export: export, Head: "3:" + h3 + "#x"}, true, "saved heads: line 1 is not SEQUENCE:HASH"},
		{pageCall{Export: export, Head: "# nothing kept yet"}, true, "saved heads: the list holds no heads"},
		{pageCall{Export: export, Head: h5 + " 2026-10-02"}, true, "saved heads: line 1 is not SEQUENCE:HASH"},
		{pageCall{Export: change, Signers: signersV2, Head: list}, true, "cannot be compared with saved heads"},
		// A second head on one line is refused, whatever the line ends became on the way.
		{pageCall{Export: export, Signers: signers, Head: "5:" + h5 + " " + seven, Strict: true}, true, "saved heads: line 1 holds more than one head, or a hash in its note: put each head on a line of its own and keep hashes out of notes"},
		{pageCall{Export: export, Signers: signers, Head: "5:" + h5 + "\t" + seven}, true, "saved heads: line 1 holds more than one head, or a hash in its note: put each head on a line of its own and keep hashes out of notes"},
		{pageCall{Export: export, Signers: signers, Head: "5:" + h5 + "\r" + seven}, true, "FAIL          you saved " + seven},
		{pageCall{Export: export, Signers: signers, Head: "5:" + h5 + string(rune(0x2028)) + seven}, true, "FAIL          you saved " + seven},
		{pageCall{Export: change, Signers: signersV2, Head: "5:" + h5}, false, "cannot be compared with an end of the trail"},
	}
	var in []pageCall
	for i := range calls {
		calls[i].call.RPID, calls[i].call.Origin = exampleRP, exampleOrigin
		in = append(in, calls[i].call)
	}
	input, _ := json.Marshal(in)
	driver, err := filepath.Abs("testdata/pageheads.js")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, node, driver, filepath.Join(strings.TrimSpace(string(goroot)), "lib", "wasm", "wasm_exec.js"), scripts, packed)
	cmd.Dir = tmp
	cmd.Stdin, cmd.Stderr = bytes.NewReader(input), os.Stderr
	raw, err := cmd.Output()
	if err != nil {
		t.Fatalf("node: %v", err)
	}
	var res struct {
		Calls []struct {
			Raw  pageResult
			View pageView
		}
		Network []string
	}
	if err := json.Unmarshal(raw, &res); err != nil || len(res.Calls) != len(calls) {
		t.Fatalf("%d results for %d calls (%v): %.2000s", len(res.Calls), len(calls), err, raw)
	}
	out := res.Calls
	// Nothing the checker ran on these fields tried to make a request.
	if res.Network == nil || len(res.Network) != 0 {
		t.Errorf("requests the page tried to make (nil: the driver reported none at all): %q", res.Network)
	}

	for i, c := range calls {
		args := []string{"-rp-id", c.call.RPID, "-origin", c.call.Origin}
		if c.list {
			file := filepath.Join(tmp, fmt.Sprintf("heads-%d.txt", i))
			if err := os.WriteFile(file, []byte(c.call.Head), 0o644); err != nil {
				t.Fatal(err)
			}
			args = append(args, "-heads", file)
		} else {
			args = append(args, "-head", c.call.Head)
		}
		if c.call.Signers != "" {
			args = append(args, "-signers", c.call.Signers)
		}
		if c.call.Strict {
			args = append(args, "-strict")
		}
		code, want := runTool(t, append(args, c.call.Export)...)
		r, v := out[i].Raw, out[i].View
		var got strings.Builder
		headline := r.Result
		if r.Error != "" {
			got.WriteString(r.Error + "\n")
			headline = "Not checked: " + r.Error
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
		}
		if got.String() != want || (r.Error != "") != (code == 2) || !strings.Contains(want, c.want) {
			t.Fatalf("%q: the command line (%q) exits %d with\n%s\nthe page has\n%s", c.call.Head, args, code, want, got.String())
		}
		if v.Headline != headline || fmt.Sprint(v.Rows) != fmt.Sprint(c.call.rows(r.Error == "")) {
			t.Fatalf("%q: the page shows %+v", c.call.Head, v)
		}
	}
}
