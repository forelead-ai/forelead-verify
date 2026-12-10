package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/forelead-ai/forelead-verify/internal/auditexport"
)

// examplePartSize is the size of a part in the example, three events, so that
// the files stay small; the product's parts hold 50,000.
const examplePartSize = 3

// exampleParts is the dated example's trail of workspace, asked for from
// 2026-10-01 with no end and downloaded in parts, a minute apart, the way the
// product makes them. Each download adds an audit.exported event to the
// trail, so the trail grows while the parts are downloaded: part 1 is made
// when the trail ends at event 7 and the range has 3 parts, part 2 when it
// ends at 8, and part 3, the last, holds events 7 to 9, ending at the chain
// head it was made at.
func exampleParts(t *testing.T, workspace string) []auditexport.Bundle {
	t.Helper()
	dated := exampleDatedBundle(t)
	var trail []auditexport.Event
	add := func(kind, payload string, at time.Time) {
		var prev *auditexport.Event
		if len(trail) > 0 {
			prev = &trail[len(trail)-1]
		}
		trail = append(trail, nextEvent(t, prev, workspace, kind, payload, at))
	}
	for _, e := range dated.Events {
		at, err := time.Parse(time.RFC3339Nano, e.OccurredAt)
		if err != nil {
			t.Fatal(err)
		}
		add(e.Kind, e.Payload, at)
	}
	var parts []auditexport.Bundle
	for k := uint64(1); ; k++ {
		at := time.Date(2026, 10, 2, 13, int(k-1), 0, 0, time.UTC)
		head := uint64(len(trail))
		count := (head-1)/examplePartSize + 1
		first, last := (k-1)*examplePartSize+1, min(k*examplePartSize, head)
		p := auditexport.Bundle{Format: auditexport.Format, WorkspaceID: workspace, ExportedAt: at.Format(time.RFC3339), Selection: dated.Selection,
			Contiguous: true, FirstSequence: first, LastSequence: last, ChainHead: auditexport.Head{Sequence: head, Hash: trail[head-1].Hash},
			Events: slices.Clone(trail[first-1 : last]), Records: []auditexport.Record{}, Signatures: []auditexport.Signature{}}
		for _, e := range p.Events {
			if e.Kind == "record.signed" {
				p.Records, p.Signatures = dated.Records, dated.Signatures
			}
		}
		parts = append(parts, p)
		exported, _ := json.Marshal(map[string]any{"actorId": "user-example-admin", "events": len(p.Events), "signatures": len(p.Signatures),
			"chainHeadSequence": head, "chainHeadHash": p.ChainHead.Hash, "ids": []string{}, "from": dated.Selection.From.Format(time.RFC3339),
			"part": k, "parts": count, "firstSequence": first, "lastSequence": last})
		add("audit.exported", string(exported), at)
		if k == count {
			return parts
		}
	}
}

func partsExamples(t *testing.T) map[string][]byte {
	t.Helper()
	parts := exampleParts(t, "ws-example")
	files := map[string][]byte{"broken-part-2-of-3-other-workspace.json": indent(t, exampleParts(t, "ws-other")[1])}
	for i, p := range parts {
		files[fmt.Sprintf("example-export-part-%d-of-%d.json", i+1, len(parts))] = indent(t, p)
	}
	last := parts[len(parts)-1].ChainHead
	files["example-head-parts.txt"] = []byte(fmt.Sprintf("%d:%s\n", last.Sequence, last.Hash))
	return files
}

func TestWorkedExampleInParts(t *testing.T) {
	dir := exampleFiles(t)
	files := examples(t)
	part := func(name string) string { return filepath.Join(dir, name) }
	one, two, three := part("example-export-part-1-of-3.json"), part("example-export-part-2-of-3.json"), part("example-export-part-3-of-3.json")
	args := []string{"-rp-id", exampleRP, "-origin", exampleOrigin, "-signers", part("example-signers-v3.json"), "-head", strings.TrimSpace(string(files["example-head-parts.txt"])), "-strict"}

	// The three parts, in any order, pass together as one export.
	joined := "JOINED: 3 files checked as one export of events 1 to 9\n"
	var first string
	for _, order := range [][]string{{one, two, three}, {three, one, two}, {two, three, one}} {
		code, out := runTool(t, append(slices.Clone(args), order...)...)
		if code != 0 || !strings.HasPrefix(out, joined) || !strings.HasSuffix(out, "\nRESULT: 12 PASS, 0 FAIL, 0 NOT PROVED, 0 NOT ANCHORED: nothing failed, and nothing was left unproved or unanchored; the NOT CHECKED lines say what no check here covers\n") {
			t.Fatalf("%v: exit %d:\n%s", order, code, out)
		}
		for _, l := range []string{
			"PASS          the export starts at the first event of the workspace chain",
			"PASS          the export ends at the chain head it reports (event 9)",
			"PASS          the trail ends at the head you gave (event 9, hash ",
			"PASS          9 of 9 events: each hash was re-computed from the event's own contents",
			`PASS          signature sig-example-1: record task-example-1 version 1, "merge:approved": made at 2026-10-01T11:00:00Z, while Example Approver's passkey was in force`,
			"PASS          event 7 records the export of this signer list (SHA-256 ",
		} {
			if !strings.Contains(out, "\n"+l) {
				t.Fatalf("want line %q in:\n%s", l, out)
			}
		}
		onlyReportLines(t, strings.TrimPrefix(out, joined), "PASS", "FAIL", "NOT PROVED", "NOT ANCHORED", "NOT CHECKED")
		if first != "" && out != first {
			t.Fatalf("the order of the files changed the report:\n%s\n%s", first, out)
		}
		first = out
	}

	// Joined, they are checked as one file holding all of them: the export
	// made at once, when part 3 was made, gives the same lines.
	parts := exampleParts(t, "ws-example")
	whole := parts[2]
	whole.FirstSequence, whole.Events = 1, slices.Concat(parts[0].Events, parts[1].Events, parts[2].Events)
	whole.Records, whole.Signatures = parts[1].Records, parts[1].Signatures
	path := filepath.Join(t.TempDir(), "whole.json")
	if err := os.WriteFile(path, indent(t, whole), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, out := runTool(t, append(slices.Clone(args), path)...); code != 0 || joined+out != first {
		t.Fatalf("exit %d: one file holding every part reads\n%s\nand the parts\n%s", code, out, first)
	}

	// A part alone is not the whole trail the head was given for.
	if code, out := runTool(t, append(slices.Clone(args), two)...); code != 1 || strings.Contains(out, "JOINED") ||
		!strings.Contains(out, "\nFAIL          the trail ends at event 6 (hash ") || !strings.Contains(out, "\nNOT ANCHORED  chain start not anchored: the export begins at event 4") {
		t.Fatalf("part 2 alone: exit %d:\n%s", code, out)
	}

	// A missing middle part, and a part from another workspace, are refused
	// before anything is checked.
	for _, c := range []struct {
		files []string
		want  string
	}{
		{[]string{three, one}, "events 4 to 6 are in none of the files: a part is missing between " + one + " and " + three + "; or, if every part the instance gave you is here, the instance left these events out, and this is not a whole trail. In sequence order the files are: " + one + " (events 1 to 3), " + three + " (events 7 to 9)\n"},
		{[]string{one, part("broken-part-2-of-3-other-workspace.json"), three}, one + " is an export of workspace \"ws-example\" and " + part("broken-part-2-of-3-other-workspace.json") + " of workspace \"ws-other\": the parts of one export are all of one workspace\n"},
	} {
		if code, out := runTool(t, append(slices.Clone(args), c.files...)...); code != 2 || out != c.want {
			t.Fatalf("%v: exit %d:\n%s", c.files, code, out)
		}
	}
	// The part from the other workspace is an export of its own, sound on its own.
	if code, out := runTool(t, "-rp-id", exampleRP, "-origin", exampleOrigin, part("broken-part-2-of-3-other-workspace.json")); code != 0 || !strings.Contains(out, " 0 FAIL,") {
		t.Fatalf("the other workspace's part alone: exit %d:\n%s", code, out)
	}
}

// What the command refuses for several files, and when: too many, or too
// large together, before any is read.
func TestPartsOnTheCommandLine(t *testing.T) {
	dir := exampleFiles(t)
	base := []string{"-rp-id", exampleRP, "-origin", exampleOrigin}
	one, two, three := filepath.Join(dir, "example-export-part-1-of-3.json"), filepath.Join(dir, "example-export-part-2-of-3.json"), filepath.Join(dir, "example-export-part-3-of-3.json")
	var many []string
	for i := range auditexport.MaxParts + 1 {
		many = append(many, filepath.Join(dir, fmt.Sprintf("missing-%d.json", i)))
	}
	// An unreadable file first: the size refusal must come before any read.
	tmp := t.TempDir()
	locked := filepath.Join(tmp, "locked.json")
	if err := os.WriteFile(locked, []byte("{}"), 0); err != nil {
		t.Fatal(err)
	}
	large := []string{locked}
	for i := range auditexport.MaxJoined / auditexport.MaxExport {
		path := filepath.Join(tmp, fmt.Sprintf("full-%d.json", i))
		f, err := os.Create(path)
		if err == nil {
			err = f.Truncate(auditexport.MaxExport) // sparse: no disk, nothing read
		}
		if err != nil || f.Close() != nil {
			t.Fatal(err)
		}
		large = append(large, path)
	}
	for _, c := range []struct {
		name string
		args []string
		want string
	}{
		{"too many files", append(slices.Clone(base), many...), "an export is checked from at most 64 files at once, and 65 were given\n"},
		{"too large together", append(slices.Clone(base), large...), "the files are larger than 1073741824 bytes together\n"},
		{"a missing part file", append(slices.Clone(base), one, filepath.Join(dir, "missing.json")), "no such file or directory\n"},
		{"a change bundle", append(slices.Clone(base), one, filepath.Join(dir, "example-change-bundle.json")), filepath.Join(dir, "example-change-bundle.json") + " is a change bundle: a change bundle is checked on its own, never together with other files\n"},
		{"the same part twice", append(slices.Clone(base), two, one, two), two + " and " + two + " overlap: both hold event 4. In sequence order the files are: " + one + " (events 1 to 3), " + two + " (events 4 to 6), " + two + " (events 4 to 6)\n"},
		{"print-signers takes one file", []string{"-print-signers", one, three}, partsUsage + "\n"},
		{"no file", base, partsUsage + "\n"},
		{"a flag after the file", append(slices.Clone(base), one, "-strict"), partsUsage + "\n"},
		{"a flag after two files", append(slices.Clone(base), one, two, "-head"), partsUsage + "\n"},
	} {
		if code, out := runTool(t, c.args...); code != 2 || !strings.HasSuffix(out, c.want) || strings.Contains(out, "RESULT") {
			t.Errorf("%s: exit %d:\n%s", c.name, code, out)
		}
	}
	if os.Getuid() == 0 {
		t.Log("running as root, so the locked file is readable and only the message is checked")
	}
}
