package auditexport

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// Evidence stored later beside an acceptance statement that kept none: the
// checker binds it to the statement's own event, says what the later check
// found, and keeps reading the statement's results as stored.

// laterEvidence adds, at the end of the trail, evidence for the plain
// fixture's one "met" item, bound to its acceptance statement, and returns
// its sequence.
func (f *changeFixture) laterEvidence(kind string, edit func(p map[string]any)) uint64 {
	f.t.Helper()
	st := f.eventAt(f.acceptedAt)
	p := map[string]any{"taskId": chTask, "version": 1, "taskHash": f.p.Change.Checked.TaskHash, "commit": chCommit,
		"statementKind": st.Kind, "statementHash": st.Hash, "items": []map[string]any{
			{"number": 1, "path": "a.go", "line": 3, "quote": "return works", "check": "confirmed"},
		}}
	if edit != nil {
		edit(p)
	}
	return f.event(kind, p)
}

// laterStatement is the plain fixture with an acceptance statement of nine
// items: three "met" with no evidence, one not met, and five "met" that hold
// some evidence or a check of their own.
func laterStatement(t *testing.T) *changeFixture {
	f := plainChange(t)
	f.dropEvent(f.acceptedAt)
	f.acceptedAt = f.event("task.acceptance_check.reported", map[string]any{"taskId": chTask, "version": 1, "taskHash": f.p.Change.Checked.TaskHash, "commit": chCommit, "status": "checked", "items": []map[string]any{
		{"number": 1, "item": "it works", "result": "met", "reason": "a test shows it"},
		{"number": 2, "item": "it is fast", "result": "met", "reason": "a benchmark"},
		{"number": 3, "item": "it is documented", "result": "met", "reason": "the readme says so"},
		{"number": 4, "item": "it is small", "result": "not met", "reason": "it is not"},
		{"number": 5, "item": "it logs", "result": "met", "reason": "a log line", "path": "c.go", "line": 1, "quote": "log(x)", "evidenceCheck": "confirmed"},
		{"number": 6, "item": "it retries", "result": "met", "reason": "it says so", "evidenceCheck": "not confirmed"},
		{"number": 7, "item": "it stops", "result": "met", "reason": "a test shows it", "test": "TestStops"},
		{"number": 8, "item": "it starts", "result": "met", "reason": "a file shows it", "path": "d.go"},
		{"number": 9, "item": "it waits", "result": "met", "reason": "a line shows it", "quote": "wait()"},
	}})
	f.p.Change.Statements.Acceptance = f.acceptedAt
	return f
}

func TestChangeBundleAcceptanceEvidenceStoredLater(t *testing.T) {
	f := plainChange(t)
	seq := f.laterEvidence(AcceptanceEvidenceKind, nil)
	got := said(CheckWith(f.seal(), f.options()))
	wantLines(t, got,
		fmt.Sprintf("PASS acceptance check: event %d (task.acceptance_check.reported) for task version 1: checked, 1 of 1 items met; it is a model's judgement\n", f.acceptedAt),
		fmt.Sprintf("PASS acceptance check evidence: event %d (task.acceptance_check.evidence_backfilled) adds to the statement in event %d the evidence for 1 \"met\" item, which the instance stored later from the runner's report in the task's session log; the instance's later check found 1 in the published change (0 of them a line in a documentation file), did not find 0, and could not check 0; the statement's results stand as first stored\n", seq, f.acceptedAt))
	if strings.Contains(got, "FAIL") {
		t.Fatalf("failed:\n%s", got)
	}
	// Each of the later check's findings is counted where it belongs.
	f = laterStatement(t)
	f.laterEvidence(AcceptanceEvidenceKind, func(p map[string]any) {
		p["items"] = []map[string]any{{"number": 1, "path": "README.md", "line": 2, "quote": "it works always", "check": "confirmed", "documentation": true},
			{"number": 2, "path": "b.go", "quote": "x := 1 + 1", "check": "not confirmed"}, {"number": 3, "test": "TestWorks", "check": "not checked"}}
	})
	wantLines(t, said(CheckWith(f.seal(), f.options())), "the evidence for 3 \"met\" items, which the instance stored later from the runner's report in the task's session log; the instance's later check found 1 in the published change (1 of them a line in a documentation file), did not find 1, and could not check 1;")
}

// Evidence for another statement, changed evidence, and two of them fail.
func TestChangeBundleAcceptanceEvidenceMustFitItsStatement(t *testing.T) {
	notAbout := "FAIL acceptance check evidence: event {seq} is not about the statement in event {statement}"
	for name, c := range map[string]struct {
		edit func(f *changeFixture)
		want string
	}{
		"another statement's hash": {func(f *changeFixture) {
			f.laterEvidence(AcceptanceEvidenceKind, func(p map[string]any) { p["statementHash"] = strings.Repeat("0", 64) })
		}, notAbout},
		"another kind of statement": {func(f *changeFixture) {
			f.laterEvidence(AcceptanceEvidenceKind, func(p map[string]any) { p["statementKind"] = "task.acceptance_check.backfilled" })
		}, notAbout},
		"another commit": {func(f *changeFixture) {
			f.laterEvidence(AcceptanceEvidenceKind, func(p map[string]any) { p["commit"] = strings.Repeat("0", 40) })
		}, notAbout},
		"changed after it was stored": {func(f *changeFixture) {
			seq := f.laterEvidence(AcceptanceEvidenceKind, nil)
			e := f.eventAt(seq)
			e.Payload = strings.Replace(e.Payload, `"check":"confirmed"`, `"check":"not checked"`, 1)
		}, "FAIL acceptance check evidence: event {seq} was changed after it was recorded"},
		"two of them": {func(f *changeFixture) {
			f.laterEvidence(AcceptanceEvidenceKind, nil)
			f.laterEvidence(AcceptanceEvidenceKind, nil)
		}, "FAIL acceptance check evidence: events {first} and {seq} both add evidence to the statement of task version 1"},
	} {
		t.Run(name, func(t *testing.T) {
			f := plainChange(t)
			c.edit(f)
			seq := f.p.Events[len(f.p.Events)-1].Sequence
			want := strings.NewReplacer("{seq}", fmt.Sprint(seq), "{first}", fmt.Sprint(seq-1), "{statement}", fmt.Sprint(f.acceptedAt)).Replace(c.want)
			got := said(CheckWith(f.seal(), f.options()))
			wantLines(t, got, want)
			if strings.Contains(got, "PASS acceptance check evidence") {
				t.Fatalf("passed as well:\n%s", got)
			}
		})
	}
}

// Evidence the instance would not read as fitting its statement fails, as
// the instance shows none of it.
func TestChangeBundleAcceptanceEvidenceMustFitItsItems(t *testing.T) {
	quote := func(n any) map[string]any {
		return map[string]any{"number": n, "path": "a.go", "line": 3, "quote": "return works", "check": "confirmed"}
	}
	with := func(n any, k string, v any) map[string]any { m := quote(n); m[k] = v; return m }
	for name, items := range map[string][]map[string]any{
		"no entries":                          {},
		"number 0":                            {quote(0)},
		"a number past the statement":         {quote(10)},
		"a number that is not whole":          {quote(1.5)},
		"numbers out of order":                {quote(2), quote(1)},
		"one item twice":                      {quote(1), quote(1)},
		"an item that is not met":             {quote(4)},
		"an item with its own evidence":       {quote(5)},
		"an item with its own check":          {quote(6)},
		"an item with its own test":           {quote(7)},
		"an item with its own path":           {quote(8)},
		"an item with its own quote":          {quote(9)},
		"a path without its quote":            {with(1, "quote", "")},
		"a quote without its path":            {with(1, "path", "")},
		"no evidence at all":                  {{"number": 1, "check": "confirmed"}},
		"a test with a path":                  {{"number": 1, "test": "TestWorks", "path": "a.go", "check": "not checked"}},
		"an unknown check":                    {with(1, "check", "proved by the runner")},
		"no check":                            {with(1, "check", nil)},
		"documentation not confirmed":         {{"number": 1, "path": "a.go", "line": 3, "quote": "return works", "check": "not confirmed", "documentation": true}},
		"documentation on a test":             {{"number": 1, "test": "TestWorks", "check": "confirmed", "documentation": true}},
		"documentation on a quote and a test": {{"number": 1, "path": "a.go", "line": 3, "quote": "return works", "test": "TestWorks", "check": "confirmed", "documentation": true}},
	} {
		t.Run(name, func(t *testing.T) {
			f := laterStatement(t)
			seq := f.laterEvidence(AcceptanceEvidenceKind, func(p map[string]any) { p["items"] = items })
			got := said(CheckWith(f.seal(), f.options()))
			wantLines(t, got, fmt.Sprintf("FAIL acceptance check evidence: event %d does not fit the statement in event %d\n", seq, f.acceptedAt))
			if strings.Contains(got, "PASS acceptance check evidence") {
				t.Fatalf("passed as well:\n%s", got)
			}
		})
	}
	// The same statement takes evidence for each of its "met" items that
	// holds none: a quote, a test, and a confirmed documentation line.
	f := laterStatement(t)
	f.laterEvidence(AcceptanceEvidenceKind, func(p map[string]any) {
		p["items"] = []map[string]any{quote(1), {"number": 2, "test": "TestFast", "check": "not checked"},
			{"number": 3, "path": "README.md", "line": 2, "quote": "it is documented", "check": "confirmed", "documentation": true}}
	})
	if got := said(CheckWith(f.seal(), f.options())); strings.Contains(got, "FAIL") || !strings.Contains(got, "the evidence for 3 \"met\" items") {
		t.Fatalf("fitting evidence:\n%s", got)
	}
}

// An old bundle reads exactly as before: no evidence line, and every line the
// same as for the same bundle before evidence could be stored later. A
// checker that does not know the new kind (a previous release) reads a new
// bundle the way this one reads an event of a kind it does not know: a link
// of the trail and nothing more, so nothing fails and the acceptance line is
// the old one. Only the count of events differs.
func TestChangeBundleAcceptanceEvidenceOldAndNewCheckers(t *testing.T) {
	old := plainChange(t)
	oldReport := said(CheckWith(old.seal(), old.options()))
	if strings.Contains(oldReport, "evidence") || strings.Contains(oldReport, "FAIL") {
		t.Fatalf("an old bundle:\n%s", oldReport)
	}
	// The same bundle with one more event of a kind the checker does not read.
	unknown := plainChange(t)
	unknown.laterEvidence("task.acceptance_check.some_later_kind", nil)
	unknownReport := said(CheckWith(unknown.seal(), unknown.options()))
	if strings.Contains(unknownReport, "FAIL") {
		t.Fatalf("an unread kind failed the bundle:\n%s", unknownReport)
	}
	lines := func(report string) []string {
		// From the merge line on: the lines above count the events and name
		// keys made for each run.
		all := strings.Split(report, "\n")
		at := slices.IndexFunc(all, func(l string) bool { return strings.HasPrefix(l, "PASS the commit that merged") })
		if at < 0 {
			t.Fatalf("no merge line in:\n%s", report)
		}
		return all[at:]
	}
	if !slices.Equal(lines(unknownReport), lines(oldReport)) {
		t.Fatalf("an unread kind changed the report:\n%s\nwant\n%s", unknownReport, oldReport)
	}
	// This checker with the new kind: the old report plus one line.
	added := plainChange(t)
	added.laterEvidence(AcceptanceEvidenceKind, nil)
	newLines := lines(said(CheckWith(added.seal(), added.options())))
	extra := slices.IndexFunc(newLines, func(l string) bool { return strings.HasPrefix(l, "PASS acceptance check evidence: ") })
	if extra < 0 || !slices.Equal(slices.Delete(slices.Clone(newLines), extra, extra+1), lines(oldReport)) {
		t.Fatalf("a new bundle:\n%v\nwant the old lines and one more:\n%v", newLines, lines(oldReport))
	}
}
