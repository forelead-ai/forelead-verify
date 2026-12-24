package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/forelead-ai/forelead-verify/internal/auditexport"
)

// The worked example of a change bundle: one made-up
// merged change with a requirement, a decision behind it and every kind of
// stored evidence. Like the export example it is generated, never stored.

const (
	changeTask   = "task-example-2"
	changeRepo   = "example/shop"
	changePR     = 42
	changeRunner = "runner-example-1"
)

var changeCommit = strings.Repeat("c0de", 10)

// exampleInstanceKey derives the EXAMPLE instance key from a public label.
// Anyone can re-derive it from this file, so it signs nothing outside the
// worked example.
func exampleInstanceKey() ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("forelead audit-verify worked example, NOT A REAL KEY: instance"))
	return ed25519.NewKeyFromSeed(seed[:])
}

func exampleInstancePublic() string {
	return hex.EncodeToString(exampleInstanceKey().Public().(ed25519.PublicKey))
}

func exampleHash(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

type changeBuilder struct {
	t    *testing.T
	p    auditexport.ChangePayload
	prev *auditexport.Event
}

// event appends one event to the made-up trail. With keep false the bundle
// leaves it out, as a real bundle leaves out events about other work.
func (b *changeBuilder) event(keep bool, kind string, payload any) uint64 {
	b.t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		b.t.Fatal(err)
	}
	n := 1
	if b.prev != nil {
		n = int(b.prev.Sequence) + 1
	}
	e := nextEvent(b.t, b.prev, b.p.WorkspaceID, kind, string(raw), time.Date(2026, 11, 2, 9, n, 0, 0, time.UTC))
	b.prev, b.p.ChainHead = &e, auditexport.Head{Sequence: e.Sequence, Hash: e.Hash}
	if keep {
		b.p.Events = append(b.p.Events, e)
	}
	return e.Sequence
}

// record adds version 1 of a record with the event that recorded it and, with
// a meaning, the approver's passkey signature on it.
func (b *changeBuilder) record(id, content, meaning string) auditexport.Record {
	b.t.Helper()
	rec := auditexport.Record{RecordID: id, Version: 1, ContentHash: exampleHash(content), Canonical: content}
	if id == changeTask {
		b.event(true, "task.created", map[string]any{"taskId": id, "version": 1, "contentHash": rec.ContentHash})
	} else {
		b.event(true, "record.created", map[string]any{"recordId": id, "version": 1, "contentHash": rec.ContentHash})
	}
	if meaning == "" {
		b.p.SupportingRecords = append(b.p.SupportingRecords, rec)
		return rec
	}
	sig := "sig-" + id
	b.p.Records = append(b.p.Records, rec)
	b.p.Signatures = append(b.p.Signatures, auditexport.Signature{SignatureID: sig, RecordID: id, Version: 1, ContentHash: rec.ContentHash, SignerID: "user-example-approver", PrintedName: "Example Approver",
		Meaning: meaning, SignedAt: "2026-11-02T09:30:00Z", Assertion: exampleAssertionFor(b.t, exampleKey(b.t, "approver"), id, rec.ContentHash, meaning)})
	b.event(true, "record.signed", map[string]any{"recordId": id, "version": 1, "contentHash": rec.ContentHash, "signatureId": sig})
	return rec
}

func exampleSource(kind string, rec auditexport.Record, role string) string {
	return fmt.Sprintf(`{"contentHash":%q,"id":%q,"kind":%q,"role":%q,"version":1}`, rec.ContentHash, rec.RecordID, kind, role)
}

// exampleChange is the payload of the worked example.
func exampleChange(t *testing.T) auditexport.ChangePayload {
	return exampleChangeOf(t, nil, nil)
}

func exampleChangeOf(t *testing.T, result, basis map[string]any) auditexport.ChangePayload {
	t.Helper()
	b := &changeBuilder{t: t, p: auditexport.ChangePayload{Format: auditexport.ChangeFormat, WorkspaceID: "ws-example", Origin: exampleOrigin, ExportedAt: "2026-11-03T12:00:00Z",
		Events: []auditexport.Event{}, Records: []auditexport.Record{}, SupportingRecords: []auditexport.Record{}, Signatures: []auditexport.Signature{}}}
	board := b.record("board-example-1", `{"derivedFrom":[],"kind":"decision-board","taskId":"`+changeTask+`","title":"Made-up decision: which currency to round in"}`, "")
	answer := b.record("answer-example-1", `{"boardHash":"`+board.ContentHash+`","boardRecordId":"board-example-1","boardVersion":1,"derivedFrom":[`+exampleSource("decision-board", board, "answer")+`],"kind":"decision-answer","responses":[{"decisionId":"currency","optionId":"cents"}]}`, "decision:answered")
	prd := b.record("prd-example-1", `{"derivedFrom":[`+exampleSource("decision-answer", answer, "decision")+`],"kind":"prd","requirements":[{"id":"R-001","text":"Made-up requirement: totals are rounded to the cent"}]}`, "plan:approved")
	task := b.record(changeTask, `{"baseCommit":"`+strings.Repeat("ba5e", 10)+`","brief":"Made-up change for the change bundle worked example","contract":{"acceptance":["Totals are rounded to the cent"]},"derivedFrom":[`+
		exampleSource("prd-requirement", prd, "requirement:R-001")+`]}`, "merge:approved")
	bind := func(more map[string]any) map[string]any {
		more["taskId"], more["version"], more["taskHash"], more["commit"] = changeTask, 1, task.ContentHash, changeCommit
		return more
	}
	b.event(false, "record.viewed", map[string]any{"recordId": "someone-elses-record"})
	c := auditexport.Change{TaskID: changeTask, Repository: changeRepo, PRNumber: changePR, Links: []string{}, Decisions: auditexport.DecisionsRecorded,
		Checked:  auditexport.CheckedVersion{Version: 1, TaskHash: task.ContentHash, Commit: changeCommit},
		Approval: auditexport.ChangeApproval{SignatureID: "sig-" + changeTask, Version: 1},
		Boards:   []auditexport.ChangeBoard{{RecordID: board.RecordID, Answers: []string{answer.RecordID}}}}
	c.Statements.Risk = b.event(true, "task.risk_classes.recorded", bind(map[string]any{"riskClasses": []map[string]any{{"class": "money", "files": []string{"internal/cart/total.go"}}, {"class": "workspace", "name": "Payments", "files": []string{"internal/cart/total.go"}}}}))
	c.Statements.Acceptance = b.event(true, "task.acceptance_check.reported", bind(map[string]any{"status": "checked", "items": []map[string]any{{"number": 1, "item": "Totals are rounded to the cent", "result": "met", "reason": "a test rounds three totals"}}}))
	said := bind(map[string]any{"verdict": "no blocking issues", "basis": "derived"})
	maps.Copy(said, result)
	verdict := b.event(true, auditexport.ReviewVerdictKind, said)
	c.ReviewVerdict = auditexport.ChangeVerdict{Stored: true, Verdict: "no blocking issues", EventSequence: verdict, Events: []uint64{verdict}}
	merged := map[string]any{"taskId": changeTask, "version": 1, "commit": changeCommit, "action": "merge", "result": "merged", "repository": changeRepo, "prNumber": changePR}
	maps.Copy(merged, basis)
	merge := b.event(true, "task.merge.attempted", merged)
	c.Merged = auditexport.MergedCommit{Commit: changeCommit, Source: auditexport.MergedByEvent, EventSequence: merge}
	b.event(true, "task.transitioned", map[string]any{"taskId": changeTask, "sequence": 7, "from": "in_review", "to": "merged"})
	b.event(false, "task.created", map[string]any{"taskId": "someone-elses-task"})
	c.Statements.CheckHistory = b.event(true, "task.checks.recorded", map[string]any{"taskId": changeTask, "repository": changeRepo, "prNumber": changePR, "outcome": "merged", "head": changeCommit,
		"commits": []map[string]any{{"commit": changeCommit, "history": "read", "failed": []map[string]any{{"check": "lint", "result": "passed on the same commit"}}}}})
	evidence := fmt.Sprintf(`{"commit":%q,"results":[{"name":"unit tests","scope":"unit","status":"passed"},{"name":"lint","scope":"static","status":"passed"}],"runnerId":%q,"taskHash":%q,"taskVersion":1}`, changeCommit, changeRunner, task.ContentHash)
	b.p.GateResults = &auditexport.GateResults{DeliveryRunnerID: changeRunner, DeclarationSHA256: exampleHash("made-up gate declaration"), Evidence: evidence, EvidenceSHA256: exampleHash(evidence)}
	manifest := `{"jobId":"job-example-1","modelId":"example-model","taskId":"` + changeTask + `"}`
	b.p.RunManifests = []auditexport.RunManifest{{ContentHash: exampleHash(manifest), Canonical: manifest, Signature: strings.Repeat("5e", 64), SignedByRunner: changeRunner, Commits: []string{changeCommit}}}
	b.p.Change = c
	return b.p
}

// sealed signs payload with the example instance key. With under, the payload
// goes out under the signature made for under: a file edited after signing.
func sealed(t *testing.T, payload auditexport.ChangePayload, under *auditexport.ChangePayload) []byte {
	t.Helper()
	text := func(p auditexport.ChangePayload) string {
		raw, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	signed := payload
	if under != nil {
		signed = *under
	}
	env, err := auditexport.SignChange(text(signed), exampleInstanceKey())
	if err != nil {
		t.Fatal(err)
	}
	env.Payload = text(payload)
	return indent(t, env)
}

func exampleSignersV2(t *testing.T) auditexport.SignerList {
	a := exampleAssertion(t, exampleKey(t, "approver"), exampleHash("x"))
	return auditexport.SignerList{Format: auditexport.SignersFormatV2, Signers: []auditexport.Signer{{Name: "Example Approver", CredentialID: a.CredentialID, PublicKey: a.PublicKey}},
		InstanceKeys: []auditexport.InstanceKey{{Role: auditexport.InstanceRole, Origin: exampleOrigin, PublicKey: exampleInstancePublic()}}}
}

// changeBroken are the broken copies: the good bundle with one thing changed
// after the instance signed it, which is all someone without the instance key can do.
var changeBroken = map[string]func(*auditexport.ChangePayload){
	"broken-change-record-changed.json": func(p *auditexport.ChangePayload) {
		r := &p.Records[len(p.Records)-1]
		r.Canonical = strings.Replace(r.Canonical, "Made-up change", "Made-up change, edited later", 1)
	},
	"broken-change-approval-missing.json": func(p *auditexport.ChangePayload) { p.Signatures = p.Signatures[:len(p.Signatures)-1] },
	"broken-change-check-result-changed.json": func(p *auditexport.ChangePayload) {
		p.GateResults.Evidence = strings.Replace(p.GateResults.Evidence, `"name":"lint","scope":"static","status":"passed"`, `"name":"lint","scope":"static","status":"skipped"`, 1)
	},
	"broken-change-verdict-changed.json": func(p *auditexport.ChangePayload) {
		for i := range p.Events {
			if p.Events[i].Kind == auditexport.ReviewVerdictKind {
				p.Events[i].Payload = strings.Replace(p.Events[i].Payload, `"basis":"derived"`, `"basis":"reported"`, 1)
			}
		}
	},
	"broken-change-other-commit-merged.json": func(p *auditexport.ChangePayload) { p.Change.Merged.Commit = strings.Repeat("0bad", 10) },
}

func changeExamples(t *testing.T) map[string][]byte {
	t.Helper()
	good := exampleChange(t)
	files := map[string][]byte{"example-change-bundle.json": sealed(t, good, nil), "example-signers-v2.json": indent(t, exampleSignersV2(t))}
	for name, mutate := range changeBroken {
		p := exampleChange(t)
		mutate(&p)
		files[name] = sealed(t, p, &good)
	}
	return files
}

func changeArgs(dir string) []string {
	return []string{"-rp-id", exampleRP, "-origin", exampleOrigin, "-signers", filepath.Join(dir, "example-signers-v2.json"), "-strict"}
}

// The worked example of a change bundle: the complete bundle passes under
// -strict, and each broken copy fails with its plain reason. The instance key
// in the expected lines is derived here, never stored.
func TestWorkedChangeExample(t *testing.T) {
	dir := exampleFiles(t)
	key := exampleInstancePublic()
	notSigned := "FAIL          the bundle is not what the instance key signed: something in it (a record, a signature, an event, the gate results, a run manifest, the review verdict line or a commit) was changed after signing, or another key signed it"
	failed := ": FAILED: this bundle does not match what Forelead recorded"
	for _, c := range []struct {
		file   string
		code   int
		lines  []string // whole report lines
		result string
		never  []string // what would be a false reason for this file
	}{
		{"example-change-bundle.json", 0, []string{
			"PASS          a forelead-change-bundle-v1 file for workspace ws-example, one change (task task-example-2): 13 events, 4 record versions, 3 signatures",
			"PASS          signed by instance key " + key + " (signer list, role: instance at https://forelead.example): the bundle is exactly what that key signed, made 2026-11-03T12:00:00Z when the workspace trail ended at event 15; every line below that is not a passkey line rests on this signature",
			"PASS          4 record versions: the trail records each with the content hash in this file",
			"PASS          merge approval: signature sig-task-example-2 is on task task-example-2 version 1, the version checked",
			"PASS          the commit that merged is the commit that was checked (" + changeCommit + "), by merge event (event 12); the instance records it as the pull request's last commit",
			"PASS          risk classes: event 9 (task.risk_classes.recorded) for task version 1 at the checked commit names 2: money, workspace \"Payments\"",
			"PASS          acceptance check: event 10 (task.acceptance_check.reported) for task version 1: checked, 1 of 1 items met; it is a model's judgement",
			"PASS          check results: event 15 (task.checks.recorded) is the check history of pull request 42: 1 commits read, 1 checks failed at least once",
			"PASS          check results: the gate results of runner runner-example-1 for task version 1 at the checked commit match their digest: unit tests passed, lint passed",
			"PASS          1 run manifests: content hash re-computed; 1 carry a runner signature",
			`PASS          review verdict: "no blocking issues", stored as event 11 (task.review_verdict.recorded) before the instance recorded the merge (event 12), for the commit that merged; the bundle names 1 statement for that commit, and that none was left out rests on the instance signature; it is a model's judgement`,
			`PASS          decision board board-example-1: answered, "decision:answered" signature sig-answer-example-1`,
			"PASS          3 records stand behind this change (1 requirements, 1 decision answers named as sources): each is in the bundle with the content hash its user names",
			"NOT CHECKED   a build or a release: this is a merge record, and nothing links it to a build or a release yet",
		}, "RESULT: 19 PASS, 0 FAIL, 0 NOT PROVED, 0 NOT ANCHORED: nothing failed, and nothing was left unproved or unanchored; the NOT CHECKED lines say what no check here covers", nil},
		// A tampered copy gives the plain reason and no reason that is not true of it.
		{"broken-change-record-changed.json", 1, []string{notSigned,
			"FAIL          record task-example-2 version 1: its content does not match its content hash",
			"NOT PROVED    the merge approval, the statements, the gate results, the run manifests, the review verdict and the records behind the change were not checked: each is tied to the checked task version, and this file does not hold that version as it names it"}, failed,
			[]string{"is not in the file", "linked to no commit", "merge approval: no", "names none"}},
		{"broken-change-approval-missing.json", 1, []string{notSigned,
			"FAIL          the audit trail records signature sig-task-example-2 on record task-example-2 version 1, but the export leaves that signature out",
			`FAIL          merge approval: no "merge:approved" signature on task task-example-2 version 1 is in the bundle, or the bundle's links do not lead back to that version`}, failed,
			[]string{"is not in the file", "linked to no commit", "were not checked"}},
		{"broken-change-check-result-changed.json", 1, []string{notSigned,
			"FAIL          check results: the gate results do not match their digest, so they were changed"}, failed,
			[]string{"is not in the file", "linked to no commit", "were not checked"}},
		{"broken-change-verdict-changed.json", 1, []string{notSigned,
			"FAIL          event 11 (task.review_verdict.recorded): its contents do not match its hash, so it was changed after it was recorded",
			"FAIL          review verdict: event 11 was changed after it was recorded, so what this file says about the review verdict is not what was recorded"}, failed,
			[]string{"is not in the file", "linked to no commit", "were not checked", "do not say that"}},
		{"broken-change-other-commit-merged.json", 1, []string{notSigned,
			"FAIL          the commit that merged (" + strings.Repeat("0bad", 10) + ") is not the commit that was checked (" + changeCommit + "): the checks and the approval in this bundle are about a different commit",
			"NOT PROVED    the check history and the review verdict were not checked: each is tied to the merge, and what this file says about the merge failed the check above"}, failed,
			[]string{"is not in the file", "linked to no commit", "do not say that", "FAIL          review verdict", "FAIL          check results"}},
	} {
		t.Run(c.file, func(t *testing.T) {
			code, out := runTool(t, append(changeArgs(dir), filepath.Join(dir, c.file))...)
			if code != c.code || !strings.HasSuffix(out, c.result+"\n") {
				t.Fatalf("exit %d (want %d), want the last line to end %q in:\n%s", code, c.code, c.result, out)
			}
			for _, l := range c.lines {
				if !strings.Contains(out, "\n"+l+"\n") {
					t.Fatalf("want line %q in:\n%s", l, out)
				}
			}
			for _, l := range c.never {
				if strings.Contains(out, l) {
					t.Fatalf("%q is not true of this file, and the result says it:\n%s", l, out)
				}
			}
			for _, group := range []string{"-- file format --", "-- instance signature --", "-- audit trail --", "-- records --", "-- signatures --", "-- change --", "-- not checked --"} {
				if !strings.Contains(out, group+"\n") {
					t.Fatalf("no %q group in:\n%s", group, out)
				}
			}
		})
	}
}

func TestChangeBundleFlags(t *testing.T) {
	dir := exampleFiles(t)
	good := filepath.Join(dir, "example-change-bundle.json")
	base := []string{"-rp-id", exampleRP, "-origin", exampleOrigin}
	// A change bundle has no end of the trail to compare with.
	if code, out := runTool(t, append(append(changeArgs(dir), "-head", strings.Repeat("0", 64)), good)...); code != 2 || !strings.Contains(out, "a change bundle holds a pick of events, not a whole trail") {
		t.Fatalf("-head with a change bundle: exit %d:\n%s", code, out)
	}
	// Without the owner's list the instance key is only the file's own word: fine without -strict, a failure with it.
	want := "NOT ANCHORED  the instance signature matches the key in the file, and a forged file can carry its own key; give -signers with a forelead-signers-v2 list that names the instance key"
	if code, out := runTool(t, append(base, good)...); code != 0 || !strings.Contains(out, "\n"+want+"\n") {
		t.Fatalf("no list: exit %d:\n%s", code, out)
	}
	if code, out := runTool(t, append(base, "-strict", good)...); code != 1 || !strings.Contains(out, "FAILED under -strict") {
		t.Fatalf("no list, strict: exit %d:\n%s", code, out)
	}
	// The older list names the people and no instance key: the bundle's key is not in it.
	if code, out := runTool(t, append(base, "-signers", filepath.Join(dir, "example-signers.json"), good)...); code != 1 ||
		!strings.Contains(out, "\nFAIL          signed with instance key "+exampleInstancePublic()+", which is not in the signer list\n") {
		t.Fatalf("a v1 list: exit %d:\n%s", code, out)
	}
	// The newer list still checks an audit export: its instance keys are not asked about.
	head, _ := os.ReadFile(filepath.Join(dir, "example-head.txt"))
	if code, out := runTool(t, append(changeArgs(dir), "-head", string(head), filepath.Join(dir, "example-export.json"))...); code != 0 || !strings.HasSuffix(out, "RESULT: 8 PASS, 0 FAIL, 0 NOT PROVED, 0 NOT ANCHORED: nothing failed, and nothing was left unproved or unanchored; the NOT CHECKED lines say what no check here covers\n") {
		t.Fatalf("an export with a v2 list: exit %d:\n%s", code, out)
	}
}

func TestPrintSignersListsTheInstanceKeyAsARole(t *testing.T) {
	dir := exampleFiles(t)
	code, out := runTool(t, "-print-signers", filepath.Join(dir, "example-change-bundle.json"))
	if code != 0 || !strings.Contains(out, `"format": "forelead-signers-v2"`) || !strings.Contains(out, `"role": "instance"`) || !strings.Contains(out, `"origin": "https://forelead.example"`) ||
		!strings.Contains(out, `"unverified": "UNVERIFIED:`) {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if _, err := auditexport.ParseSigners([]byte(out)); err == nil || !strings.Contains(err.Error(), `still marked "unverified"`) {
		t.Fatalf("printed list accepted as trusted: %v", err)
	}
	// The instance key is listed by its role and where it runs, never under a person's name.
	var l auditexport.SignerList
	if err := json.Unmarshal([]byte(out), &l); err != nil {
		t.Fatal(err)
	}
	for _, s := range l.Signers {
		if s.PublicKey == exampleInstancePublic() {
			t.Fatalf("the instance key is listed as a person: %+v", s)
		}
	}
	// Once the owner deletes the line, it is the published list.
	l.Unverified = ""
	want, _ := os.ReadFile(filepath.Join(dir, "example-signers-v2.json"))
	if got := indent(t, l); string(got) != string(want) {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
	// A bundle changed after signing prints no list: its key vouches for nothing in it.
	if code, out := runTool(t, "-print-signers", filepath.Join(dir, "broken-change-record-changed.json")); code != 1 || !strings.Contains(out, "not what the instance key in it signed") {
		t.Fatalf("a changed bundle: exit %d:\n%s", code, out)
	}
}
