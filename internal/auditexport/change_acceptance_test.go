package auditexport

import (
	"strings"
	"testing"
)

// The acceptance line counts a statement with Forelead's check of the
// evidence (it has an instructions version) in the shown words; one stored
// before that reads as it always has, since its "met" items kept no evidence.
func TestChangeBundleAcceptanceLineInTheShownWords(t *testing.T) {
	items := []map[string]any{
		{"number": 1, "item": "it works", "result": "met", "reason": "r", "path": "a.go", "line": 3, "quote": "return works", "evidenceCheck": "confirmed"},
		{"number": 2, "item": "it is tested", "result": "met", "reason": "r", "test": "TestWorks", "evidenceCheck": "confirmed"},
		{"number": 3, "item": "it is written down", "result": "cannot tell", "reason": "the only evidence found is a line in a documentation file",
			"path": "README.md", "line": 4, "quote": "it works always", "evidenceCheck": "confirmed", "documentation": true},
		{"number": 4, "item": "it is fast", "result": "not met", "reason": "r"},
		{"number": 5, "item": "it is small", "result": "cannot tell", "reason": "the parts of the change disagree", "partsDisagree": true},
		{"number": 6, "item": "it is kind", "result": "cannot tell", "reason": "the quoted text was not found on a changed line of that file in the published change",
			"path": "b.go", "quote": "be kind always", "evidenceCheck": "not confirmed"},
	}
	older := []map[string]any{
		{"number": 1, "item": "it works", "result": "met", "reason": "r"},
		{"number": 2, "item": "it is fast", "result": "not met", "reason": "r"},
		{"number": 3, "item": "it is small", "result": "cannot tell", "reason": "r"},
	}
	for name, c := range map[string]struct {
		version string
		items   []map[string]any
		want    string
		never   string
	}{
		"with an instructions version":        {"0123456789ab", items, "for task version 1: checked, 6 items: 2 evidence found, 1 documentation only, 1 not met, 2 cannot tell; it is a model's judgement", "items met"},
		"from a runner that sent none":        {"not reported", items, "for task version 1: checked, 6 items: 2 evidence found, 1 documentation only, 1 not met, 2 cannot tell; it is a model's judgement", "items met"},
		"stored before the evidence was kept": {"", older, "for task version 1: checked, 1 of 3 items met; it is a model's judgement", "evidence found"},
		"one item":                            {"0123456789ab", items[:1], "for task version 1: checked, 1 item: 1 evidence found, 0 documentation only, 0 not met, 0 cannot tell; it is a model's judgement", "1 items"},
		// The old line stays as it was, "items" included.
		"one item stored before the evidence was kept": {"", older[:1], "for task version 1: checked, 1 of 1 items met; it is a model's judgement", "1 item:"},
	} {
		t.Run(name, func(t *testing.T) {
			f := plainChange(t)
			f.dropEvent(f.acceptedAt)
			p := map[string]any{"taskId": chTask, "version": 1, "taskHash": f.p.Change.Checked.TaskHash, "commit": chCommit, "status": "checked", "items": c.items}
			if c.version != "" {
				p["instructionsVersion"], p["parts"] = c.version, 2
			}
			f.p.Change.Statements.Acceptance = f.event("task.acceptance_check.reported", p)
			got := said(CheckWith(f.seal(), f.options()))
			wantLines(t, got, "PASS acceptance check: event ", c.want)
			if strings.Contains(got, c.never) {
				t.Fatalf("%q in the report:\n%s", c.never, got)
			}
		})
	}
}
